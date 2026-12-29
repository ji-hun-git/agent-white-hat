"""What a shell command does to files, read the way a shell reads it and never run.

commands() takes a command line apart: pipelines, groups, loops, substitutions, redirections, here-documents, and the folder each
part runs in after a `cd`. touched() says what the parts read, write and delete; text_arguments() says which words are only text
(a commit message, a search pattern); downloads_run() says where something fetched ends up being run.

Everything here is a single pass over text of limited length; what it cannot read it leaves to the rules that search the text.
"""
from __future__ import annotations

import re
import shlex
from bisect import bisect_right
from collections import Counter
from functools import lru_cache
from itertools import accumulate

from .lazyre import lazy, once
from .places import _ON_WINDOWS, holds_credentials, runs_later, tidy
from .plaindata import dataclass, field
from .shellnames import _escaped, with_arguments
from .shellfold import _ASSIGN, _FETCHES, _READS_STDIN, _TAKES_VALUE, _WRAPPERS

MAX = 131_072
_PLAIN = lazy(r"[^\s\"'\\;&|<>()`$#]+")
_REDIR = lazy(r"(?:\d{1,2}|&)?(?:>>|>\||>&|>|<<<|<<-?|<&|<>|<)")
_SPACE = lazy(r"[ \t\r]+|\\\r?\n")
_WINDOWS = lazy(r"^(?:[A-Za-z]:|\.{1,2}|~|%\w+%|\$env:\w+|\$\w+|\\)(?:$|\\)")  # how a Windows path begins


_TAKEN_AWAY = lazy(r"\\(?:([\\$`])|\n)")


@dataclass
class Word:
    text: str  # as the program gets it, substitutions left as they are written
    start: int
    end: int
    quoted: bool = False  # some part stood in quotes, so the shell expands no wildcard there
    inner: list = field(default_factory=list)  # (kind, text) of $( ), ` ` and <( ) in it


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    sets: list[Word] = field(default_factory=list)  # NAME=value in front of it
    redirs: list[tuple[str, Word]] = field(default_factory=list)
    errors: list[Word] = field(default_factory=list)  # those of redirs that take only what the program complains about: 2>/dev/null
    here: str | None = None  # the text of a here-document or here-string
    here_at: tuple[int, int, bool] | None = None  # where a here-document stands, and whether the shell leaves its text alone
    group: list | None = None  # ( ... ), { ...; }, a loop: pipelines
    cwd: str = ""
    start: int = 0
    end: int = 0
    wrapped: list[str] = field(default_factory=list)  # sudo, timeout, ... that stood in front

    named: tuple[str, str] = field(default=("", ""), repr=False, compare=False)  # the first word and the program it names: asked for dozens of times

    def told(self) -> str | None:
        """The text of a here-document as the program gets it: behind <<EOF without quotes the shell takes the backslash of \\$ and \\` away."""
        if self.here is None or self.here_at is None or self.here_at[2] or "\\" not in self.here:
            return self.here
        return _TAKEN_AWAY.sub(lambda m: m.group(1) or "", self.here)

    @property
    def program(self) -> str:
        if not self.words:
            return ""
        first = self.words[0].text
        if self.named[0] is not first:
            name = first.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
            self.named = (first, name[:-4] if name.endswith((".exe", ".cmd", ".bat")) and len(name) > 4 else name)
        return self.named[1]

    @property
    def args(self) -> list[Word]:
        return self.words[1:]


_BRACKETS = lazy(r"[\\'\"()}]|\$\{|<<-?(?![<(])|(?<![^\s;&|({])(?:#|case(?=\s)|esac\b)")
_ANSI = lazy(r"(?:[^'\\]|\\.)*", re.S)  # what $'...' holds
_BEGINS = lazy(r"(?:^|[;&|({!\n]|\b(?:then|do|else|elif|if|while|until|time))[^\S\n]*$")
_ENDS_WITH = lazy(r"[^\S\n]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([\w.+-]+))")


@lru_cache(maxsize=32)
def _ends(s: str) -> dict[int, int]:
    """What _closing found in this text: the place behind an opening one -> the place behind what closes it. [-1]: how often nothing did."""
    return {-1: 0}


def _closing(s: str, i: int) -> int:
    """Index just after what closes the " or the bracket before i, or -1. A "$(...)" has quotation marks of its own, ${...} can hold either,
    and what stands in a here-document, in a comment or before the ) of a case closes nothing."""
    known = _ends(s)
    if i in known or known[-1] > 8:  # a text in which this fails again and again is none of a Unix shell
        return known.get(i, -1)
    stack, at, document = [(s[i - 1], i)], i, (len(s), 0)
    while stack and (m := _BRACKETS.search(s, at)):
        if m.start() > document[0]:
            at, document = document[1], (len(s), 0)
            continue
        kind, sign, at = stack[-1][0], m.group(), m.end()
        code = kind in "(c"
        if sign == "\\":
            at += 1
        elif sign == "'":
            if code or kind == "{" and not any(k == '"' for k, _ in stack):
                if s[m.start() - 1] == "$" and m.start():
                    at = _ANSI.match(s, at).end()
                if (at := s.find("'", at) + 1) == 0:
                    break
        elif sign == '"' and kind != '"' or sign == "(" and (code or s[m.start() - 1] == "$") or sign == "${":
            stack.append((sign[-1], at))
        elif sign == kind or sign == ")" and kind == "(" or sign == "}" and kind == "{" or sign == "esac" and kind == "c":
            known[stack.pop()[1]] = at
        elif not code:
            continue
        elif sign == "#":
            if (at := s.find("\n", at)) < 0:
                break
        elif sign == "case":
            if _BEGINS.search(s[max(0, m.start() - 12):m.start()]):
                stack.append(("c", -2 - at))
        elif sign[:2] == "<<" and document[1] == 0 and (word := _ENDS_WITH.match(s, at)):
            line = s.find("\n", word.end())
            end = s.find("\n" + (last := word.group(1) or word.group(2) or word.group(3)), line) if line >= 0 else -1
            if end >= 0:
                at, document = word.end(), (line, end + 1 + len(last))
    if stack:
        known[-1] += 1
        known.update((start, -1) for _, start in stack)
    return known[i]


def _match_paren(s: str, i: int) -> int:
    """Index just after the bracket that closes the one before i, or len(s)."""
    if (end := _closing(s, i)) >= 0:
        return end
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == '"':
            i = _match_quote(s, i + 1)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return n


def _is_sum(s: str, i: int) -> bool:
    """$((1 + 2)), and not $((a; b) && c), which runs commands."""
    return s.startswith("$((", i) and s.startswith(")", max(0, _closing(s, i + 3)))


def _held(s: str, i: int, j: int) -> str:
    """What stands between the bracket before i and the one before j, which may be missing."""
    return s[i:max(i, j - 1)] if s[j - 1:j] == ")" else s[i:j]


def _match_quote(s: str, i: int) -> int:
    """Index just after the " that closes the one before i, or len(s)."""
    if (end := _closing(s, i)) >= 0:
        return end
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        else:
            i += 1
    return n


def _word(s: str, i: int) -> Word:
    """The word that starts at i."""
    start, n = i, len(s)
    out: list[str] = []
    word = Word("", start, start)
    while i < n:
        m = _PLAIN.match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        c = s[i]
        if c == "'":
            j = s.find("'", i + 1)
            j = n if j < 0 else j
            out.append(s[i + 1:j])
            word.quoted = True
            i = j + 1
        elif c == '"':
            j = _match_quote(s, i + 1)
            body = s[i + 1:j - 1] if j <= n and s[j - 1:j] == '"' and j - 1 > i else s[i + 1:j]
            _inner(body, word.inner)
            out.append(re.sub(r"\\([\"$`\\\n])", lambda m: "" if m.group(1) == "\n" else m.group(1), body) if "\\" in body else body)
            word.quoted = True
            i = j
        elif c == "$" and s.startswith("$'", i):
            j = _ANSI.match(s, i + 2).end()
            out.append(_escaped(s[i + 2:j]))
            word.quoted = True
            i = j + 1
        elif c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            if i + 1 < n and s[i + 1] in "\r\n":
                break
            # how the word begins says whether it is a Windows path; joining all of it at each backslash would take quadratic time
            if i + 1 < n and (s[i + 1].isalnum() or s[i + 1] in "._*") and _WINDOWS.match("".join(out[:40])[:400] if len(out) > 40 else "".join(out)):
                out.append("\\")
                i += 1
            else:
                out.append(s[i + 1:i + 2])
                i += 2
        elif c == "$" and s.startswith("$(", i) and not _is_sum(s, i):
            j = _match_paren(s, i + 2)
            word.inner.append(("$", _held(s, i + 2, j)))
            out.append(s[i:j])
            i = j
        elif c == "$" and s.startswith("${", i):
            j = _closing(s, i + 2)
            j = j if j >= 0 else s.find("}", i) + 1 or n
            _inner(s[i:j], word.inner)  # ${X:-$(id)}
            out.append(s[i:j])
            i = j
        elif c == "`":
            j = s.find("`", i + 1)
            j = n if j < 0 else j
            word.inner.append(("$", s[i + 1:j]))
            out.append(s[i:j + 1])
            i = j + 1
        elif c in "<>" and s.startswith("(", i + 1) and i == start:
            j = _match_paren(s, i + 2)
            word.inner.append((c, _held(s, i + 2, j)))
            out.append(s[i:j])
            i = j
        elif c in "$#":
            if c == "#" and i == start:
                break
            out.append(c)
            i += 1
        elif c in "(" and i > start and s[i - 1] in "$=@?*+!":  # $((1+2)), a=(x y), @(a|b)
            j = _match_paren(s, i + 1)
            if s[start:i] == "@":  # in PowerShell a list of what the commands in it say
                word.inner.append(("$", _held(s, i + 1, j)))
            else:
                _inner(s[i:j], word.inner)
            out.append(s[i:j])
            i = j
        else:
            break
    word.text, word.end = "".join(out), i
    return word


def _inner(body: str, into: list) -> None:
    """The substitutions in a text that the shell fills in: "...", ${...}, a here-document."""
    i = 0
    while (i := min((k for k in (body.find("$(", i), body.find("`", i)) if k >= 0), default=-1)) >= 0:
        if (len(body[max(0, i - 40):i]) - len(body[max(0, i - 40):i].rstrip("\\"))) % 2:  # \$( stays as it is
            i += 1
        elif body[i] == "`":
            j = body.find("`", i + 1)
            if j < 0:
                return
            into.append(("$", body[i + 1:j]))
            i = j + 1
        elif _is_sum(body, i):
            i += 3
        else:
            j = _match_paren(body, i + 2)
            into.append(("$", _held(body, i + 2, j)))
            i = j


_BLOCK = lazy(r"\s*\{")
_A_NAME = lazy(r"\$(?:\w+|\{\w+\})")
_TEXT_ALONE = lazy(r"[(\s]*(?:'([^']*)'|\"([^\"]*)\")[\s)]*")


def _bracket(s: str, i: int, j: int) -> Word:
    """A round bracket behind a command: ("text") is the text, everything else is run."""
    if m := _TEXT_ALONE.fullmatch(s, i, j):
        word = Word(m.group(1) or m.group(2) or "", i, j, True)
        _inner(m.group(2) or "", word.inner)
        return word
    return Word(s[i:j], i, j, False, [("$", s[i + 1:max(i + 1, j - 1)])])


DEEPEST = 12  # commands inside commands, level by level
_COPROC = lazy(r"\s+(?:\w+\s+)?(?=[({]|(?:if|for|while|until|case)\s)")
_GAP = lazy(r"(?:\s|\\\n|(?<=\s)#[^\n]*(?![^\n]))+")
_OPENS = {"while", "until", "for", "if", "case", "select"}
_CLOSES = {"done", "fi", "esac"}
_SKIP = {"then", "do", "else", "elif", "!", "&", "time"}
_CD = {"cd", "pushd", "set-location", "sl", "chdir"}
_NAMES_A_BLOCK = lazy(r"[ \t]+([\w:.-]{1,80})\s*(?:\(\s*\)\s*)?(\(|\{)")  # function f {, function f() {, and PowerShell's function f ($a) {


class _Reader:
    def __init__(self, text: str, cwd: str) -> None:
        self.s, self.cwd, self.i = text, cwd, 0
        self.pending: list[tuple[Command, Word, bool]] = []  # here-documents whose text comes after the line
        self.functions: dict[str, list] = {}
        self.bodies: dict[str, str] = {}  # the same as text
        self.defined: list[tuple[int, int, list, str]] = []  # where each of them stands

    def newline(self) -> None:
        self.i += 1
        for cmd, end, tabs in self.pending:
            lines, begin, stop = [], self.i, self.i
            while self.i < len(self.s):
                j = self.s.find("\n", self.i)
                j = len(self.s) if j < 0 else j
                line = self.s[self.i:j]
                self.i = j + 1
                if (line.lstrip("\t") if tabs else line).rstrip("\r") == end.text:
                    break
                lines.append(line)
                stop = j
            if cmd.here_at and not cmd.here_at[2]:  # cat <<A <<B: only the last arrives, and the shell fills in both
                cmd.sets.append(Word("", *cmd.here_at[:2], True))
                _inner(cmd.here or "", cmd.sets[-1].inner)
            cmd.here = "\n".join(lines)
            cmd.here_at = (begin, stop, end.quoted)
        self.pending = []

    def define(self, name: str, depth: int) -> None:
        """The body of a function. A second one of that name takes nothing back: the first may have run before."""
        begin, lines = self.i, self.pipelines(depth + 1)
        self.functions[name] = self.functions.get(name, []) + lines
        self.defined.append((begin, self.i, lines, name))
        body = self.s[begin:self.i].rstrip("\n")
        self.bodies[name] = "\n".join(filter(None, [self.bodies.get(name), body[:-1] if body[-1:] in ("}", ")") else body]))

    def case(self, cmd: Command, depth: int) -> None:
        """case WORD in PATTERN) ...;; esac, from behind the word case."""
        s, n, cmd.group = self.s, len(self.s), []
        cmd.sets.append(_word(s, m.end() if (m := _GAP.match(s, self.i)) else self.i))
        self.i = max(cmd.sets[0].end, self.i)
        begun = False
        while self.i < n:
            if m := _GAP.match(s, self.i):
                self.i = m.end()
            w = _word(s, self.i)
            if w.text == "esac" and not w.quoted:
                self.i = w.end
                break
            if w.end <= self.i:  # ( | ) and what else stands between patterns
                closes = s[self.i:self.i + 1] == ")"
                self.i += 1
                if closes and begun:
                    cmd.group += self.pipelines(depth + 1, True)
                    begun = False
                continue
            cmd.sets.append(w)
            begun = begun or w.text != "in" or len(cmd.sets) > 2
            self.i = w.end

    def pipelines(self, depth: int = 0, clause: bool = False) -> list[list[Command]]:
        """Up to the bracket or word that closes this group; a clause of a case ends at ;; or before esac."""
        out: list[list[Command]] = []
        line: list[Command] = []
        cmd = Command(cwd=self.cwd, start=self.i)
        s, n = self.s, len(self.s)

        def finish(pipe: bool = False) -> None:
            nonlocal cmd, line
            if cmd.words or cmd.group is not None or cmd.redirs or cmd.sets or self.pending and self.pending[-1][0] is cmd:
                cmd.end = cmd.end or self.i
                self.unwrap(cmd)
                line.append(cmd)
                if not pipe and len(line) == 1 and cmd.program in _CD:
                    said = [w.text for w in cmd.args if not w.text.startswith("-") or w.text == "-"]
                    folder = next(iter(said[len(said) > 1 and said[0].lower() == "/d":]), "~")  # cd /d %USERPROFILE%; cd /d alone is a drive for Git Bash
                    if folder != "-" and (len(self.cwd) < 1024 or re.match(r"[/~$%\\]|[A-Za-z]:|\.\.", folder)):  # a folder deeper than that is a trick to make this slow
                        self.cwd = tidy(folder, self.cwd if len(self.cwd) < 4096 else "/")  # no system has a longer path
            if not pipe and line:
                out.append(line)
                line = []
            cmd = Command(cwd=self.cwd, start=self.i)

        while self.i < n:
            m = _SPACE.match(s, self.i)
            if m:
                self.i = m.end()
                continue
            c = s[self.i]
            if c == "\n":
                if line and not (cmd.words or cmd.group is not None or cmd.redirs or cmd.sets):  # a | goes on in the next line
                    self.newline()
                    cmd.start = self.i
                    continue
                finish()
                self.newline()
            elif s.startswith(("&&", "||", ";;", ";&"), self.i):
                finish()
                self.i += 3 if s.startswith(";;&", self.i) else 2
                if clause and s[self.i - 2] == ";":
                    return out
            elif c == "|":
                finish(pipe=True)
                self.i += 2 if s.startswith("|&", self.i) else 1
                cmd.start = self.i
            elif (m := _REDIR.match(s, self.i)) and not (s.startswith(("<(", ">("), self.i)) and (not m.group()[0].isdigit() or not cmd.words or cmd.words[-1].end < self.i):
                self.redirect(cmd, m)
            elif c in ";&":
                finish()
                self.i += 1
            elif c == "(":
                self.i += 1
                if cmd.words and len(cmd.words) == 1 and re.match(r"\s*\)", s[self.i:self.i + 8]):  # name() { ...; }
                    self.i = s.index(")", self.i) + 1
                    name = cmd.words[0].text
                    m = re.compile(r"\s*([({])").match(s, self.i)
                    if m and depth < 12:
                        self.i = m.end()
                        keep = self.cwd
                        self.define(name, depth)
                        self.cwd = keep
                    cmd = Command(cwd=self.cwd, start=self.i)
                elif depth < 12 and not cmd.words:
                    keep = self.cwd
                    cmd.group = self.pipelines(depth + 1)
                    self.cwd = keep
                    cmd.end = self.i
                elif cmd.words and s[self.i - 2] in " \t\n(,:=+" and cmd.words[-1].text != "in":  # PowerShell runs what stands there and hands on what it says, as $( ) does. Other shells know no such bracket
                    j = _match_paren(s, self.i)
                    if not _BLOCK.match(s, j):  # function name ($a) { ... }
                        cmd.words.append(_bracket(s, self.i - 1, j))
                        cmd.end = self.i = j
            elif c == ")":
                self.i += 1
                finish()
                return out
            elif c == "#" and (self.i == 0 or s[self.i - 1] in " \t\n;&|("):
                j = s.find("\n", self.i)
                self.i = n if j < 0 else j
            else:
                w = _word(s, self.i)
                if w.end <= self.i:  # nothing this reader knows: step over it
                    self.i += 1
                    continue
                self.i = w.end
                plain = not w.quoted and not w.inner
                if w.text == "{" and plain and len(cmd.words) == 1 and cmd.words[0].text == ".":  # . { ... } in PowerShell: a block, started here
                    cmd.words.clear()
                if not cmd.words and cmd.group is None and plain:
                    if clause and w.text == "esac":
                        self.i = w.start
                        finish()
                        return out
                    if w.text == "case" and depth < DEEPEST:
                        self.case(cmd, depth)
                        cmd.end = self.i
                        continue
                    if w.text in ("}", *_CLOSES):
                        finish()
                        return out
                    if w.text == "{" or w.text in _OPENS:
                        if depth < 12:
                            cmd.group = self.pipelines(depth + 1)
                            cmd.end = self.i
                        continue
                    if w.text in _SKIP:
                        continue
                    if w.text == "coproc":
                        self.i = m.end() if (m := _COPROC.match(s, self.i)) else self.i
                        continue
                    if w.text in ("function", "filter"):
                        m = _NAMES_A_BLOCK.match(s, self.i)
                        opens = _match_paren(s, m.end()) if m and m.group(2) == "(" else m.start(2) if m else 0
                        if m and depth < 12 and (at := _BLOCK.match(s, opens)):
                            self.i, keep = at.end(), self.cwd
                            self.define(m.group(1), depth)
                            self.cwd = keep
                            cmd = Command(cwd=self.cwd, start=self.i)
                            continue
                        if w.text == "function":
                            continue
                if not cmd.words and _ASSIGN.match(s, w.start) and not s[w.start:w.end].startswith(("\"", "'")):
                    cmd.sets.append(w)
                else:
                    cmd.words.append(w)
                cmd.end = self.i
        finish()
        return out

    def redirect(self, cmd: Command, m: re.Match) -> None:
        op = m.group().lstrip("0123456789&")
        aside = m.group()[0].isdigit() and int(re.match(r"\d+", m.group()).group()) > 1 and op[:1] == ">"
        self.i = m.end()
        s = self.s
        if op in (">&", "<&") and re.match(r"[\d-]", s[self.i:self.i + 1]):
            self.i += 1
            return
        while sp := _SPACE.match(s, self.i):
            self.i = sp.end()
        w = _word(s, self.i)
        self.i = max(w.end, self.i)
        if op in ("<<", "<<-"):
            self.pending.append((cmd, w, op == "<<-"))
        elif op == "<<<":
            cmd.here = w.text
            cmd.redirs.append(("<<<", w))
        elif w.text:
            cmd.redirs.append((">>" if op == ">>" else "<" if op == "<" else ">", w))
            if aside:
                cmd.errors.append(w)
        cmd.end = self.i

    @staticmethod
    def unwrap(cmd: Command) -> None:
        """Take off what only starts another program: sudo, env A=b, nohup, timeout 5, xargs."""
        for _ in range(12):
            if len(cmd.words) < 2 or cmd.program == "stdin" or cmd.program not in _WRAPPERS and not (_A_NAME.fullmatch(cmd.program) and cmd.words[1].text.rsplit("/", 1)[-1] in CHANGERS | READERS):  # $SUDO rm
                return
            words = cmd.words[1:]
            name = cmd.program
            if name == "command" and words[0].text in ("-v", "-V"):
                return
            while words:
                t = words[0].text
                if t in _TAKES_VALUE and len(words) > 1:
                    value = words[1].text.rsplit("/", 1)[-1]
                    words = words[1:] if value.startswith("-") or _READS_STDIN.match(value) or value in _WRAPPERS else words[2:]
                elif t.startswith("-") or re.fullmatch(r"[\d.]+[smhd]?|0x[0-9a-fA-F]+|\{\}", t):
                    words = words[1:]
                elif _ASSIGN.match(t):
                    cmd.sets.append(words[0])
                    words = words[1:]
                else:
                    break
            if not words:
                return
            cmd.wrapped.append(name)
            cmd.words = words


@once
def script_of(text: str, cwd: str = "") -> Script:
    """A command line taken apart, once for all the checks that look at it. They only read it."""
    return Script(text, cwd)


def _parts(body: str, cwd: str, bodies: dict[str, str] | None = None) -> list[list[Command]]:
    """Every pipeline of a text: also behind a bracket too many, and in the functions it defines, whose text is added to bodies."""
    reader, out = _Reader(body, cwd), []
    while reader.i < len(body):
        out += reader.pipelines()
    if bodies is not None:
        bodies.update(reader.bodies)
    return [*out, *(line for lines in reader.functions.values() for line in lines)]


class Script:
    """A command line taken apart. unread: more stands inside it than this reads, so what it says is not all there is."""

    def __init__(self, text: str, cwd: str = "") -> None:
        self.unread = False
        self.text = text if len(text) <= MAX else ""
        self.pipelines: list[list[Command]] = []
        reader = _Reader(self.text, tidy(cwd) if cwd else "")
        try:
            while reader.i < len(self.text):  # a bracket too many ends a group early; the rest is read on its own
                self.pipelines += reader.pipelines()
        except RecursionError:
            self.unread = True
        self.functions, self.bodies, self.defined = reader.functions, reader.bodies, reader.defined
        self.top = [item for line in self.pipelines for item in _flat(line)]
        self._places: tuple[list[int], list[int], list[int]] | None = None
        self.each: list[tuple[Command, list[Command], int]] = []  # (command, its pipeline, its place in it)
        self._collect(self.pipelines, 0)
        for body in self.functions.values():
            self._collect(body, 1)

    def _collect(self, pipelines: list[list[Command]], depth: int) -> None:
        for line in pipelines:
            for k, cmd in enumerate(line):
                self.each.append((cmd, line, k))
                held: list = [x for w in [*cmd.words, *cmd.sets, *(w for _, w in cmd.redirs)] for x in w.inner]
                if cmd.here and cmd.here_at and not cmd.here_at[2]:  # the shell fills in what an unquoted here-document holds
                    _inner(cmd.here, held)
                if depth >= DEEPEST:
                    self.unread = self.unread or bool(cmd.group or held)
                    continue
                if cmd.group:
                    self._collect(cmd.group, depth + 1)
                for _, body in held:
                    self._collect(_parts(body, cmd.cwd, self.bodies), depth + 1)

    def at(self, pos: int) -> tuple[Command, list[Command], int] | None:
        """The command whose words a position in the text falls in (what stands in a substitution belongs to the word it is part of)."""
        if self._places is None:
            order = sorted((n for n, item in enumerate(self.top) if item[0].group is None), key=lambda n: self.top[n][0].start)
            ends = accumulate((max(self.top[n][0].end, self.top[n][0].start + 1) for n in order), max)
            self._places = order, [self.top[n][0].start for n in order], list(ends)  # ends: how far those up to here reach
        order, starts, ends = self._places
        best, k = None, bisect_right(starts, pos) - 1
        while k >= 0 and ends[k] > pos:
            cmd = self.top[order[k]][0]
            if pos < max(cmd.end, cmd.start + 1) and any(w.start <= pos < w.end for w in self.words_of(cmd)):
                best = min(best or (cmd.end - cmd.start, order[k]), (cmd.end - cmd.start, order[k]))  # the innermost, and of two the first
            k -= 1
        return self.top[best[1]] if best else None

    @staticmethod
    def words_of(cmd: Command) -> list[Word]:
        return [*cmd.words, *cmd.sets, *(w for _, w in cmd.redirs)]


# -------------------------------------------------------------------------------------------- words that are only text

_MESSAGE = {"-m", "--message", "--title", "--body", "--notes", "--subject", "--description", "--comment", "--grep", "--author", "--reason", "--summary", "--subject-line", "-S", "-G"}
_TEXT_PROGRAMS = {"git", "gh", "glab", "hub", "jj", "svn", "hg", "jira", "linear", "changie", "changeset", "tea", "bd", "npm", "yarn", "pnpm"}
_SEARCHERS = {"grep", "egrep", "fgrep", "rg", "ripgrep", "ag", "ack", "findstr", "select-string", "sls", "ugrep", "zgrep", "pgrep"}
_LEAVES_OUT = lazy(r"^--?(?:exclude|exclude-dir|exclude-from|ignore|ignore-pattern|ignore-dir|glob|iglob|include|not-path|skip|filter)$")
_PRINTS = {"echo", "printf", "write-host", "write-output", "print"}
_RUNS_TEXT = {"eval", "source", ".", "iex", "invoke-expression", "crontab", "at", "batch"}
_WORDY = lazy(r"(?:ignore|\.(?:md|mdx|txt|rst|adoc|log|csv|gitattributes|editorconfig))$", re.I)


_A_DOCUMENT = lazy(r"\s{0,99}cat\s{0,5}<<-?\s{0,5}(?:'([^'\n]{1,60})'|\"([^\"\n]{1,60})\"|\\?([\w.-]{1,60}))[^\S\n]{0,9}\n")


def document_in(body: str) -> tuple[int, int] | None:
    """Where the text stands in `cat <<'EOF' … EOF`, the way agents write a commit message of several lines, with nothing in it that the shell fills in."""
    m = _A_DOCUMENT.match(body)
    if not m:
        return None
    end = m.group(1) or m.group(2) or m.group(3)
    rest = body[m.end():]
    at = 0 if re.match(rf"\t*{re.escape(end)}\s*$", rest) else next((x.start() for x in re.finditer(rf"\n\t*{re.escape(end)}[^\S\n]*(?=\n|$)", rest)), -1)
    if at < 0 or re.sub(rf"^\n?\t*{re.escape(end)}", "", rest[at:]).strip():
        return None
    return (m.end(), m.end() + at) if m.group(1) or m.group(2) or not re.search(r"\$\(|`|\$\{", rest[:at]) else None


def _only_a_document(body: str) -> bool:
    return document_in(body) is not None


def text_arguments(script: Script) -> list[tuple[int, int, str]]:
    """(start, end, kind) of words that are not read as a path or a command: "text" (a message, a printed sentence, a search pattern)
    or "pattern" (the program of sed, a wildcard something is told to leave out)."""
    out: list[tuple[int, int, str]] = []
    runs_text = any(c.program in _RUNS_TEXT or k and (_READS_STDIN.match(c.program) or c.program in ("ssh", "docker", "kubectl", "podman", "tee", "xargs") or "xargs" in c.wrapped)
                    or any(kind == ">" for w in c.words for kind, _ in w.inner) or any(w.text.startswith(">(") for _, w in c.redirs) for c, _, k in script.each)
    names = Counter(w.text for c, _, _ in script.each for w in c.words)
    for cmd, line, k in script.top:
        prog = cmd.program
        args = cmd.args
        had = len(out)

        def mark(w: Word, kind: str, value_of: str = "", cmd=cmd) -> None:
            if not w.inner or kind == "text" and all(_only_a_document(body) for _, body in w.inner):
                out.append((w.start + len(value_of), w.end, kind))

        if prog in _TEXT_PROGRAMS or prog == "docker" and args and args[0].text in ("commit",):
            for a, b in zip(args, args[1:], strict=False):
                if a.text in _MESSAGE or prog in ("gh", "glab") and a.text in ("-t", "-b", "-n") or prog == "git" and re.fullmatch(r"-[a-z]{1,4}m", a.text):
                    mark(b, "text")
            for a in args:
                m = re.match(r"(--(?:message|title|body|notes|subject|description|comment|grep|author|reason)=)", a.text)
                if m:
                    mark(a, "text", m.group(1))
        elif prog in _SEARCHERS:
            given = False
            skip = False
            for n, a in enumerate(args):
                if skip:
                    skip = False
                    continue
                if a.text in ("-e", "--regexp", "-pattern") and n + 1 < len(args):
                    mark(args[n + 1], "text")
                    given = skip = True
                elif _LEAVES_OUT.match(a.text.lower()) or a.text in ("-g",):
                    if n + 1 < len(args):
                        mark(args[n + 1], "text")
                    skip = True
                elif re.match(r"--(?:include|exclude|exclude-dir|glob|regexp|ignore)=", a.text):
                    mark(a, "text")
                elif a.text in ("-A", "-B", "-C", "-m", "--max-count", "-t", "--type", "-T", "-d", "-D", "-f", "--pre"):
                    skip = a.text != "-f" or True
                elif a.text.startswith("-") and len(a.text) > 1:
                    continue
                elif not given:
                    mark(a, "text")
                    given = True
        elif prog in _PRINTS and not runs_text and k == len(line) - 1:
            targets = [w.text for op, w in cmd.redirs if op in (">", ">>")]
            if all(_WORDY.search(t) and not names[t] for t in targets):
                for a in args:
                    mark(a, "text")
        elif prog in ("sed", "gsed", "awk", "gawk", "mawk", "perl", "ruby"):
            skip = False
            for n, a in enumerate(args):
                if a.text in ("-e", "--expression") and n + 1 < len(args) or re.fullmatch(r"-[a-zA-Z0-9]*e", a.text) and prog in ("perl", "ruby") and n + 1 < len(args):
                    mark(args[n + 1], "pattern")
                    skip = True
                elif not a.text.startswith("-") and not skip:
                    if not any(x[2] == "pattern" for x in out[had:]) and prog not in ("perl", "ruby"):
                        mark(a, "pattern")
                    break
        if prog in ("tar", "rsync", "zip", "7z", "find", "du", "cp", "git", "eslint", "prettier", "rclone", "docker", "tree", "cloc", "ruff", "black", "mypy", "pytest", "jest", "robocopy", "xcopy", "tsc", "scp", "fd"):
            taking = False
            for n, a in enumerate(args):
                low = a.text.lower()
                if re.match(r"--(?:exclude|exclude-dir|ignore|ignore-pattern|filter|extend-exclude|exclude-vcs-ignores)=", low):
                    mark(a, "pattern")
                elif _LEAVES_OUT.match(low) and n + 1 < len(args):
                    mark(args[n + 1], "pattern")
                elif prog in ("zip", "7z") and low == "-x":
                    taking = True
                elif taking and not low.startswith("-"):
                    mark(a, "pattern")
                elif prog == "find" and low in ("-path", "-name", "-wholename", "-iname") and n and args[n - 1].text in ("-not", "!") and n + 1 < len(args):
                    mark(args[n + 1], "pattern")
                elif taking:
                    taking = low == "-x"
                elif prog == "git" and a.quoted and any(x.text == "ls-files" for x in args):
                    mark(a, "pattern")
    return out


def _flat(line: list[Command], depth: int = 0):
    for k, cmd in enumerate(line):
        yield cmd, line, k
        if cmd.group and depth < DEEPEST:
            for inner in cmd.group:
                yield from _flat(inner, depth + 1)


def blanked(text: str, spans: list[tuple[int, int, str]], kinds: tuple[str, ...]) -> str:
    """The text with those words replaced by as many underscores, so every position stays where it was."""
    out, last = [], 0
    for a, b, kind in sorted(spans):
        if kind in kinds and a >= last:
            out += [text[last:a], re.sub(r"[^\n]", "_", text[a:b])]
            last = b
    return "".join(out) + text[last:]


# Programs that look at a file's name, rights or place, or use it as their own settings, without giving away what it says.
_IN_PLACE = {"ssh", "autossh", "mosh", "ssh-add", "ssh-keygen", "ssh-copy-id", "ssh-keyscan", "chmod", "chown", "chgrp", "ls", "dir", "stat", "test", "[", "[[", "touch", "mkdir", "icacls", "get-acl",
             "test-path", "get-item", "get-childitem", "wc", "du", "tree", "file", "realpath", "readlink", "basename", "dirname", "which", "nano", "vi", "vim", "nvim", "emacs", "code", "cursor", "subl",
             "kubectl", "oc", "helm", "k9s", "kubectx", "kubens", "aws", "gcloud", "az", "terraform", "tofu", "pulumi", "ansible", "ansible-playbook", "export", "declare", "set", "setx", "unset", "alias", "cd", "pushd",
             "sha256sum", "md5sum", "shasum", "launchctl", "systemctl", "restorecon", "chattr", "lsattr", "getfacl", "setfacl", "keychain"}
_OWN_OPTION = lazy(r"^(?:-i|--identity(?:-file)?|--kubeconfig|--private-key(?:-file)?|--key(?:-file)?|--ssh-key|--config|--config-file|--creds?|--credentials-file|--env-file|--ssh|-F|--key-path|--cert|--cacert|--netrc-file)$")
_MOUNT = lazy(r"^(?:-v|--volume|--mount|--secret|--volumes-from)$")


def use_of(script: Script, pos: int, said: str) -> str | None:
    """What a command does with the credential file named at a position: "in place" (ssh -i KEY host, chmod, KUBECONFIG=...),
    "written", "beside" (a backup next to it), "mounted" (into a container), "elsewhere" (the text of a command judged on its own),
    None when it may read it out."""
    found = script.at(pos)
    if found is None:
        return None
    cmd = found[0]
    for w in cmd.sets:
        if w.start <= pos < w.end:
            return None if w.inner else "in place"
    for op, w in cmd.redirs:
        if w.start <= pos < w.end:
            return None if op in ("<", "<<<") or w.inner else "written"
    n = next((n for n, w in enumerate(cmd.words) if w.start <= pos < w.end), 0)
    word, prog = cmd.words[n] if cmd.words else None, cmd.program
    if word is None:
        return None
    if prog == "security" and any(w.text in ("find-certificate", "verify-cert", "list-keychains", "default-keychain", "show-keychain-info", "find-identity", "dump-trust-settings") for w in cmd.words[1:4]):
        return "in place"  # public certificates, or which keychains there are
    if word.inner:  # eval "$(keychain --eval id_ed25519)": the command inside is the one that uses it
        for _, body in word.inner:
            at = script.text.find(body, word.start)
            if 0 <= at <= pos < at + len(body) and len(body) < len(script.text):
                return use_of(Script(body), pos - at, said)
        return None
    before = cmd.words[n - 1].text if n else ""
    if prog in ("bash", "sh", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh", "eval", "su") and " " in word.text and (_TAKES_CODE.match(before) or prog == "eval"):
        return "elsewhere"
    if n == 0:
        return "in place" if not cmd.args else None
    if prog in ("docker", "podman", "nerdctl"):
        return "mounted" if _MOUNT.match(before) or re.match(r"--(?:volume|mount|secret)=|type=", word.text) else None
    if _OWN_OPTION.match(before) or re.match(r"--?(?:identity-file|kubeconfig|private-key(?:-file)?|key-file|ssh-key|config|credentials-file|env-file|netrc-file)=|IdentityFile=", word.text):
        return "in place" if prog not in ("curl", "wget", "cat") or before in ("--netrc-file", "--cert", "--key", "--cacert") else None
    if prog == "git":
        return None if any(w.text in ("add", "commit", "hash-object") for w in cmd.args[:4]) else "in place"
    if prog in _IN_PLACE:
        if prog in ("aws", "gcloud", "az") and (re.match(r"fileb?://", word.text) or re.match(r"--(?:data-)?file=", word.text) or before in ("--file", "--data-file")):
            return None  # the value of a secret, a message or a parameter: what the file says goes along
        return "in place" if not (prog in ("ssh", "aws", "kubectl", "oc", "gcloud", "az") and (" " in word.text or any(_UPLOAD_VERB.fullmatch(w.text) for w in cmd.args[:6]))) else None
    if prog in DELETERS or prog in ("tee", "sponge", "truncate"):
        return "written"
    if prog in COPIERS:
        files = _positional(cmd)
        if files and files[-1] is word and len(files) > 1:
            return "written"
        into = files[-1].text if files else ""
        if len(files) == 2 and re.fullmatch(re.escape(word.text) + r"[.~_-][\w.-]*", into):
            return "beside"
        return None
    if prog in ("sed", "gsed", "perl") and any(re.match(r"-(?:[a-zA-Z]*i|-in-place)", w.text) for w in cmd.args):
        return "written"
    if prog in ("find", "fd") and not any(w.text in ("-exec", "-execdir", "-ok", "-x", "-X", "-print0") for w in cmd.args) and len(found[1]) == found[2] + 1:
        return "in place"
    return None


# --------------------------------------------------------------------------------------------------- what it does to files

READERS = {"cat", "tac", "head", "tail", "less", "more", "bat", "batcat", "nl", "od", "xxd", "hexdump", "hd", "strings", "base64", "base32", "basenc", "jq", "yq", "sort", "uniq", "cut", "diff", "cmp", "comm",
           "paste", "fold", "fmt", "iconv", "rev", "split", "column", "pr", "view", "sqlite3", "type", "get-content", "gc", "gzip", "bzip2", "xz", "zstd", "zcat", "pbcopy", "clip", "openssl", "gpg", "gpg2", "age",
           "tr", "dd", "wl-copy", "xclip", "qrencode", "expand", "look", "shuf", "source", "."}
SEARCHERS = _SEARCHERS
# Programs that put files on somebody's server or into a container: what they name of this computer goes there.
UPLOADERS = {"aws", "s3cmd", "gsutil", "gcloud", "azcopy", "az", "mc", "b2", "s5cmd", "kubectl", "oc", "docker", "podman", "nerdctl", "ipfs", "croc", "wormhole", "magic-wormhole", "transfer", "wrangler", "vercel",
             "firebase", "syncthing", "supabase", "oci", "coscmd", "ossutil", "ossutil64", "dbxcli", "mega-put", "megacmd", "swift", "lxc", "incus", "multipass", "vagrant", "limactl"}
_UPLOAD_VERB = lazy(r"cp|scp|sync|mv|move|copy|copyto|put|put-object|upload(?:-\w{1,20})?|rsync|mirror|add|send|push|\w{1,20}:upload|transfer")
_ON_THIS_COMPUTER = lazy(r"(?:fileb?://)?((?:~|/|\.{1,2}[\\/]|\$\{?HOME\b|\$env:|%USERPROFILE%|[A-Za-z]:[\\/]|\.\w)[^\s]{0,400})", re.I)
COPIERS = {"cp", "mv", "install", "ln", "rsync", "scp", "ditto", "copy", "move", "copy-item", "move-item", "cpi", "mi", "robocopy", "xcopy", "rclone", "gcp", "gmv", "sftp",
           "rename-item", "rni", "ren", "rename"}  # a file under another name is gone from where its reader looks for it
_WITH_SLASHES = {"robocopy", "xcopy", "copy", "move"}  # whose options begin with one
_SLASH = lazy(r"//?-?[A-Za-z]{1,8}(?::[^\\/]{0,40})?|/\?")
PACKERS = {"tar", "gtar", "bsdtar", "zip", "7z", "7za", "7zz", "rar", "compress-archive", "cpio", "pax"}
DELETERS = {"rm", "unlink", "shred", "srm", "wipe", "del", "erase", "rd", "rmdir", "ri", "remove-item", "trash", "grm", "rimraf",
            "clear-content", "clc"}  # Clear-Content keeps the name and takes what the file says: for settings that hold a hook, a removal
_REMOTE = lazy(r"^(?:[\w.-]+@)?[\w.-]{2,}:(?![\\/]{0,1}[\\/]?\w:|\\)")
_OPTION_VALUE = {"tar": {"-f", "--file", "-I", "-X", "--exclude", "-T", "--transform", "--use-compress-program"}, "cp": {"-t", "--target-directory", "-S"}, "mv": {"-t", "-S"}, "rsync": {"-e", "--rsh", "--exclude", "--include", "--filter", "--bwlimit",
                 "--files-from", "--exclude-from", "--log-file", "--port", "--timeout", "--chown", "--chmod"}, "scp": {"-i", "-P", "-F", "-o", "-c", "-J", "-l", "-S"}, "head": {"-n", "-c"}, "tail": {"-n", "-c"},
                 "install": {"-m", "-o", "-g", "-t"}, "cut": {"-d", "-f", "-c", "-b"}, "sort": {"-k", "-t", "-o", "-T"}, "zip": {"-x", "-i", "-P"}, "split": {"-b", "-l", "-n", "-a"}, "jq": {"--arg", "--argjson", "--indent"},
                 "shred": {"-n", "-s"}, "truncate": {"-s", "--size", "-r"}, "tee": set(), "xxd": {"-l", "-s", "-c", "-g"}, "openssl": {"-inkey", "-key", "-CAfile", "-CApath", "-cert", "-out", "-connect", "-servername"},
                 "age": {"-i", "-o", "-r", "-R"}, "gpg": {"-r", "-u", "-o", "--output", "--homedir", "--recipient"}, "grep": {"-A", "-B", "-C", "-m", "-e", "-f", "--include", "--exclude", "--exclude-dir"},
                 "rg": {"-A", "-B", "-C", "-m", "-e", "-f", "-g", "--glob", "-t", "--type", "-T"}, "sftp": {"-i", "-P", "-F", "-o", "-b"}}


@dataclass
class Touch:
    how: str  # read | write | append | delete | move (taken away from where it was)
    path: str  # in places.tidy's spelling
    said: str  # as it was written
    program: str
    text: str | None = None  # what is written there, when the command itself says so
    to: str = ""  # where a copy goes: a path, or a remote place
    deep: bool = False  # with everything below it
    at: int = -1  # where the command begins


def _runs_stdin(words: list[str]) -> bool:
    """A shell or an interpreter that takes its program from the pipe, by whatever path it is named."""
    return bool(words) and bool(_READS_STDIN.match(" ".join([words[0].replace("\\", "/").rsplit("/", 1)[-1], *words[1:]])))


def without_documents(text: str, shell: str = "") -> str:
    """The text with what it only writes down blanked out: a page that says `curl ... | sh` runs nothing by being written (textonly.py)."""
    from .textonly import written_down

    return written_down(text, shell)[0]


def _runs_input(cmd: Command, words: list[str]) -> bool:
    """xargs bash -c, xargs -I{} sh -c '{}', parallel: each line that comes in is a command."""
    if cmd.program == "parallel" or words[:1] and words[0].rsplit("/", 1)[-1] == "parallel":
        plain = [w.text for w in cmd.args if not w.text.startswith("-")]
        return not plain or bool(_READS_STDIN.match(plain[0].rsplit("/", 1)[-1])) or plain[0] in ("{}", "eval")
    if "xargs" not in cmd.wrapped:
        return False
    if words[:1] == ["{}"] or words[:1] == ["eval"]:
        return True
    at = next((n for n, w in enumerate(words) if n and re.fullmatch(r"-[a-z]{0,6}[ce]|--eval|-command", w, re.I)), 0)
    return bool(at) and _runs_stdin(words[:1]) and (at == len(words) - 1 or bool(re.match(r"\s*(?:eval\s+)?[\"']?(?:\{\}|%|\$(?:[@*01]|\{[@*01]\}))", words[at + 1])))


def _positional(cmd: Command) -> list[Word]:
    """The words that are not options or the values of options this module knows."""
    valued = _OPTION_VALUE.get(cmd.program, set())
    out, skip, only = [], False, False
    for w in cmd.args:
        if skip:
            skip = False
        elif only:
            out.append(w)
        elif w.text == "--":
            only = True
        elif w.text in valued:
            skip = True
        elif w.text.startswith("-") and len(w.text) > 1 and not w.text.startswith("-/"):
            continue
        else:
            out.append(w)
    return out


_PASSES_ON = frozenset(("tee", "sponge", "cat", "crontab", "add-content", "set-content", "out-file", "new-item", "ni", "sc", "ac",
                        "sed", "gsed", "awk", "gawk", "grep", "egrep", "fgrep", "rg", "head", "tail", "sort", "uniq", "tac", "tr", "cut", "nl", "fold", "fmt", "expand", "envsubst", "iconv", "dos2unix"))  # these change it a little


def _alone(cmd: Command) -> str | None:
    """What a text says that stands without a command, as PowerShell prints it: 'a', "b" and @'...'@."""
    if not cmd.words or cmd.group is not None or not all(w.quoted for w in cmd.words):
        return None
    return "\n".join(w.text[2:-2] if w.text.startswith("@\n") and w.text.endswith("\n@") else w.text.removesuffix(",") for w in cmd.words)


def _all_said(lines: list[list[Command]], depth: int = 0) -> str | None:
    """What a block writes to its output: { echo a; echo b; }, if ...; then echo a; fi."""
    return "\n".join(t for part in lines[:2000] for t in [_said(part[-1], part, len(part) - 1, depth + 1)] if t) or None if depth < 12 else None


def _behind(lines: list[list[Command]], line: list[Command]) -> list[list[Command]] | None:
    """The pipelines that follow one, in the block it stands in and behind that."""
    for n, part in enumerate(lines):
        if part is line:
            return lines[n + 1:]
        for c in part:
            if c.group and (rest := _behind(c.group, line)) is not None:
                return [*rest, *lines[n + 1:]]
    return None


def _said(cmd: Command, line: list[Command], k: int, depth: int = 0) -> str | None:
    """The text a command writes to its output, when that can be seen: echo, printf, a here-document, a text without a command, a block of these."""
    if cmd.group is not None:
        return _all_said(cmd.group, depth)
    first = max(0, k - 200)
    while cmd.here is None and k > first and cmd.program in _PASSES_ON and line[k - 1].group is None and line[k - 1].program in _PASSES_ON:
        k -= 1
        cmd = line[k]
    if cmd.here is not None and cmd.program in ("cat", "tee", "", "sponge"):
        return cmd.told()
    if cmd.program in _PRINTS:
        words = [w.text for w in cmd.args]
        while words and re.fullmatch(r"-[neE]+", words[0]):
            words = words[1:]
        text = " ".join(words)
        return text.replace("\\n", "\n") if cmd.program == "printf" or any(re.fullmatch(r"-\w*e\w*", w.text) for w in cmd.args[:2]) else text
    if cmd.program in _PASSES_ON and k:
        return _said(line[k - 1], line, k - 1, depth)
    return _alone(cmd)


_EDITS = {"yq": r"-\w*i|--inplace|--in-place", "tomlq": r"-\w*i|--in-place", "xq": r"-\w*i|--in-place", "json": r"-\w*I|--in-place", "dasel": r"put|delete", "crudini": r"--(?:set|del|merge)", "ex": r"-\w*[es]\w*|\+.*",
          "vim": r"-\w*[es]\w*|-c|\+.*", "vi": r"-\w*[es]\w*|-c|\+.*", "nvim": r"-\w*[es]\w*|-c|\+.*", "plutil": r"-(?:replace|insert|remove|convert)", "plistbuddy": r"-c"}


def edits_in_place(prog: str, texts: list[str]) -> bool:
    """yq -i, gawk -i inplace, npx json -I: programs that mostly read, told to change the file."""
    prog = re.sub(r"@[\w.^~-]+$", "", prog)
    return prog in ("gawk", "awk") and any(t == "-iinplace" or t in ("-i", "--include") and texts[n + 1:n + 2] == ["inplace"] for n, t in enumerate(texts)) \
        or prog in _EDITS and any(re.fullmatch(_EDITS[prog], t) for t in texts[:12])


AS_IT_CAME = frozenset(("sort", "uniq", "tac", "shuf", "cat", "tee", "tr"))  # these hand on the lines they get


_PUT_OPTIONS = ((lazy(r"-(?:p(?:at?h?|spath)?|lit\w*|lp|filep\w*)$", re.I), "path"), (lazy(r"-na\w*$", re.I), "leaf"), (lazy(r"-(?:va\w*|inp\w*)$", re.I), "text"), (lazy(r"-(?:f|force|a|app\w*|no\w*)$", re.I), ""))


def put_into(cmd: Command) -> tuple[list[str], list[str]]:
    """The files that Set-Content, New-Item and their like are given, and the texts."""
    paths, texts, leaf, kind = [], [], "", ""
    for w in cmd.args:
        if w.text[:1] == "-" and not w.quoted:
            kind = next((what for pattern, what in _PUT_OPTIONS if pattern.match(w.text)), "other")
            continue
        if kind == "path" or not kind and not paths:
            paths.append(w.text)
        elif kind == "leaf" and cmd.program in ("new-item", "ni"):  # -Path docs -Name intro.md
            leaf = w.text
        elif kind != "other":
            texts.append(w.text)
        kind = ""
    return ([p.rstrip("/\\") + "/" + leaf for p in paths] or [leaf]) if leaf else paths, texts


_MYSELF = lazy(r"\$\{?(?:USER|USERNAME|LOGNAME|UID|EUID)\}?|(?:\$\(|`)\s*(?:id\s+-un?|id\s+-nu|whoami|logname)\s*(?:\)|`)")  # find ~ -user "$(id -un)": in the home folder that is everything


def touched(script: Script) -> list[Touch]:
    """What a command line reads, writes and deletes, for the programs people do that with."""
    out: list[Touch] = []

    def add(how: str, w: Word | str, cmd: Command, **more) -> None:
        said = w if isinstance(w, str) else w.text
        if said and said not in ("-", "/dev/null", "/dev/stdout", "/dev/stderr", "nul", "NUL", "$null", "{}", "+") and "://" not in said and len(out) < 2000:
            out.append(Touch(how, tidy(said, cmd.cwd), said, cmd.program, at=cmd.words[0].start if cmd.words else cmd.start, **more))

    def said_by(cmd: Command, line: list[Command], k: int) -> str | None:
        if cmd.program in script.functions:  # f > a.sh
            return _all_said(script.functions[cmd.program])
        if cmd.program == "exec" and not cmd.args:  # exec > a.sh: from here on
            return _all_said(_behind(script.pipelines, line) or [])
        return _said(cmd, line, k)

    for cmd, line, k in script.each:
        prog, args = cmd.program, cmd.args
        texts = [w.text for w in args]
        for op, w in cmd.redirs:
            if op == "<":
                add("read", w, cmd)
            elif op != "<<<":
                add("append" if op == ">>" else "write", w, cmd, text=said_by(cmd, line, k))
        if not prog:
            continue
        upstream = next((c for c in reversed(line[:k]) if c.program not in AS_IT_CAME or c is line[0]), None)
        fed = [w for w in (upstream.args if upstream and upstream.group is None and upstream.program in ("ls", "find", "echo", "printf", "fd") else []) if not w.text.startswith("-")] if "xargs" in cmd.wrapped else []
        if prog == "find" or prog == "fd":
            roots = []
            for w in args:
                if w.text.startswith(("-", "(", "!", "\\")) or w.text in ("(", "!"):
                    break
                roots.append(w)
            runs = [texts[n + 1].rsplit("/", 1)[-1] for n, t in enumerate(texts[:-1]) if t in ("-exec", "-execdir", "-ok", "-x", "--exec", "-X")]
            nexts = [c.program for c in line[k + 1:] if "xargs" in c.wrapped]
            names = [texts[n + 1] for n, t in enumerate(texts[:-1]) if t in ("-name", "-iname", "-path", "-ipath", "-wholename")]
            narrowed = bool(names) or any(t in ("-newer", "-mtime", "-mmin", "-atime", "-size", "-empty", "-user", "-group", "-perm", "-regex") and not (t == "-user" and _MYSELF.fullmatch(" ".join(texts[n + 1:n + 2]))) for n, t in enumerate(texts))
            for r in roots or (["."] if prog == "find" else []):
                if "-delete" in texts or any(p in DELETERS for p in runs + nexts):
                    where = tidy(r.text if isinstance(r, Word) else r, cmd.cwd)
                    if not narrowed:
                        add("delete", r, cmd, deep=True)
                    elif where.rstrip("/") in ("~", "", "/home", "/root", "/Users", "/etc", "/var", "/usr") and "-empty" not in texts and not ("-maxdepth" in texts and texts[texts.index("-maxdepth") + 1:][:1] in (["0"], ["1"])):
                        add("delete", (r.text if isinstance(r, Word) else r).rstrip("/") + "/" + (names[0] if names else "some"), cmd, deep=True)
                elif any(p in READERS or p in COPIERS or p in PACKERS or p in SEARCHERS or p in ("sh", "bash", "curl") for p in runs + nexts):
                    where = r.text if isinstance(r, Word) else r
                    add("read", r, cmd, deep=True)
                    for name in names:
                        if holds_credentials(tidy(where.rstrip("/") + "/" + name.lstrip("*/"), cmd.cwd)) and "/" in name:
                            add("read", where.rstrip("/") + "/" + name.lstrip("*/"), cmd)
        elif edits_in_place(prog, texts) or prog in ("npx", "bunx", "pnpx") and edits_in_place(next((t for t in texts if not t.startswith("-")), ""), texts):
            for w in [*_positional(cmd)[1 if prog in ("yq", "gawk", "awk", "tomlq", "xq", "npx", "bunx", "pnpx") else 0:], *(args[n + 1] for n, t in enumerate(texts[:-1]) if t in ("-f", "--file"))]:
                add("write", w, cmd)
        elif prog in SEARCHERS:
            files = _positional(cmd)
            if not any(t in ("-e", "--regexp", "-f") for t in texts):
                files = files[1:]
            deep = prog in ("rg", "ag", "ack") or any(re.match(r"-\w*[rR]|--recursive", t) for t in texts)
            for w in files:
                add("read", w, cmd, deep=deep)
        elif prog in COPIERS:
            files = _positional(cmd)
            if prog in _WITH_SLASHES and len(paths := [w for w in files if not _SLASH.fullmatch(w.text)]) > 1:  # robocopy /mir a b, copy a b /y
                files = paths[:2] if prog == "robocopy" else paths
            into = next((args[n + 1] for n, t in enumerate(texts[:-1]) if t in ("-t", "--target-directory", "-Destination", "-destination")), None)
            into = into or next((Word(t.split("=", 1)[1], 0, 0) for t in texts if t.startswith("--target-directory=")), None)
            if prog == "rclone":
                empties = files[:1] and files[0].text == "sync" and not any(re.match(r"-n$|--dry-run|--interactive|-i$", t) for t in texts)
                files = files[1:]
            else:
                empties = prog == "rsync" and any(t.startswith("--del") for t in texts) or prog == "robocopy" and any(re.fullmatch(r"(?i)//?(?:mir|purge)|-(?:mir|purge)", t) for t in texts)
            if into is None and len(files) >= 2:
                into, files = files[-1], files[:-1]
            elif into is not None:
                files = [f for f in files if f.text != into.text]
            if empties and into is not None and (not _REMOTE.match(into.text) or re.match(r"[A-Za-z]:[\\/]", into.text)):  # what the other folder does not have is deleted
                add("delete", into, cmd, deep=True)
            for w in files + fed:
                if not _REMOTE.match(w.text) or re.match(r"[A-Za-z]:[\\/]", w.text):
                    link = prog == "ln" and not (into and holds_credentials(tidy(w.text, cmd.cwd)) and not holds_credentials(tidy(into.text, cmd.cwd)))  # ln -s ~/.ssh ./public/k gives it out
                    if not link:
                        add("move" if prog in ("mv", "move", "move-item", "mi", "gmv", "rename-item", "rni", "ren", "rename") else "read", w, cmd, to=into.text if into else "", deep=True)
            if into is not None and (not _REMOTE.match(into.text) or re.match(r"[A-Za-z]:[\\/]", into.text)):
                add("write", into, cmd, to=files[0].text if files else "")
                if len(files) == 1 and not runs_later(tidy(into.text, cmd.cwd)) and (into.text.endswith(("/", "\\")) or into.text in (".", "~", "..") or "." not in into.text.rsplit("/", 1)[-1][1:]):
                    add("write", into.text.rstrip("/\\") + "/" + files[0].text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1], cmd, to=files[0].text)
        elif prog in UPLOADERS and any(_UPLOAD_VERB.fullmatch(t) for t in texts[:6]):
            given = [t.split("=", 1)[1] if t.startswith("-") else t for t in texts if not t.startswith("-") or "=" in t]
            places = [t for t in given if _ON_THIS_COMPUTER.fullmatch(t) or _REMOTE.match(t)]
            if not places or _ON_THIS_COMPUTER.fullmatch(places[0]):  # aws s3 cp s3://bucket/key ~/file brings it here
                for t in places[:6]:
                    if own := _ON_THIS_COMPUTER.fullmatch(t):
                        add("read", own.group(1), cmd, to=next((p for p in reversed(places) if not _ON_THIS_COMPUTER.fullmatch(p)), ""), deep=True)
        elif prog in PACKERS:
            flags = " ".join(t for t in texts if t.startswith("-"))
            first = texts[0] if texts else ""
            making = prog not in ("tar", "gtar", "bsdtar") or bool(re.search(r"(?:^|\s)-[a-zA-Z]*[cru]|--create|--append|--update", flags) or re.match(r"[a-zA-Z]*[cru][a-zA-Z]*$", first) and not first.startswith("-"))
            if prog in ("zip", "7z", "7za", "7zz", "rar"):
                making = prog == "zip" or first in ("a", "u")
            base = cmd.cwd
            skip = False
            outputs = 1 if prog in ("zip",) else 2 if prog in ("7z", "7za", "7zz", "rar") else 1 if first and not first.startswith("-") and prog != "compress-archive" else 0
            if prog in ("tar", "gtar", "bsdtar") and outputs and "f" in first:
                outputs = 2
            for n, w in enumerate(args):
                t = w.text
                if skip:
                    skip = False
                    continue
                if t in ("-C", "--directory", "-cd") and n + 1 < len(args):
                    base, skip = tidy(texts[n + 1], base), True
                elif re.fullmatch(r"-[a-zA-Z]*f", t) and prog.endswith("tar") or t in ("-f", "--file", "-X", "-T", "-I", "--exclude"):
                    skip = True
                elif t.startswith("-") and not (t == "-" and outputs):  # tar czf - FOLDER: the archive goes on through the pipe
                    if prog == "zip" and t in ("-x", "-i"):
                        break
                elif outputs:
                    outputs -= 1
                elif making and len(out) < 2000:
                    out.append(Touch("read", tidy(t, base), t, prog, deep=True))
        elif prog in DELETERS:
            deep = bool(re.search(r"(?:^|\s)-[a-zA-Z]*[rR]|--recursive|-recurse|/s\b", " ".join(texts), re.I)) or prog in ("rimraf", "trash")
            for w in _positional(cmd) + fed:
                if not re.fullmatch(r"/[a-zA-Z]", w.text):
                    add("delete", w, cmd, deep=deep)
                elif _ON_WINDOWS and prog in ("rm", "shred"):  # Git Bash calls C: /c
                    add("delete", Word(w.text[1] + ":/", w.start, w.end), cmd, deep=deep)
        elif prog in ("sed", "gsed", "perl", "ruby") and re.search(r"(?:^|\s)-(?:[a-zA-Z]*i|-in-place)", " ".join(texts)):
            files = [w for w in args if not w.text.startswith("-")]
            has_e = any(re.fullmatch(r"-\w*e|--expression", t) for t in texts)
            for w in files[1:]:
                add("write", w, cmd, text=" ".join(t.text for t in files[:1]) if not has_e or len(files) > 1 else None)
        elif prog in ("sed", "gsed", "awk", "gawk", "mawk"):
            files = [w for w in args if not w.text.startswith("-")]
            for w in files[0 if any(t in ("-e", "-f") for t in texts) else 1:]:
                add("read", w, cmd)
        elif prog in ("tee", "sponge", "truncate", "ed", "ex", "patch"):
            how, said = "append" if "-a" in texts else "write", _said(cmd, line, k) if prog in ("tee", "sponge") else None
            for w in _positional(cmd):
                add(how, w, cmd, text=said)
        elif prog in ("set-content", "add-content", "out-file", "new-item", "sc", "ac", "ni"):
            files, rest = put_into(cmd)
            for name in files:
                add("append" if prog in ("add-content", "ac") else "write", name, cmd, text="\n".join(rest) or _said(cmd, line, k))
        elif prog in ("curl", "wget") and any("://" in t for t in texts):
            from .effects import _saved_to

            address = next(t for t in texts if "://" in t)
            into = _saved_to([prog, *texts], address, prog)
            if into:
                add("write", into, cmd, to=address)
        elif prog == "crontab":
            files = _positional(cmd)
            if "-l" not in texts and ("-r" in texts or "-e" in texts or files or k):
                add("write", "/etc/crontab", cmd, text=_said(cmd, line, k))
        elif prog == "dd":
            for t in texts:
                if t.startswith("if=") and not t.startswith("if=/dev/"):
                    add("read", t[3:], cmd)
                elif t.startswith("of="):
                    add("write", t[3:], cmd)
        elif prog in READERS:
            for w in _positional(cmd) + fed if "-m" not in texts else ():
                if not re.fullmatch(r"\d+", w.text):
                    add("read", w, cmd, deep=False)
    return out


# ------------------------------------------------------------------------------------------------- downloads that end up run

_CONTAINER = lazy(r"^(?:docker|podman|nerdctl|kubectl|oc|lxc|flatpak-spawn|toolbox|distrobox|multipass|limactl|vagrant)$")
_RUN_TOOLS = {"uv": "run", "poetry": "run", "pipenv": "run", "hatch": "run", "pdm": "run", "conda": "run", "mamba": "run", "micromamba": "run", "rye": "run", "pixi": "run", "mise": "exec", "asdf": "exec", "direnv": "exec", "npx": "", "bundle": "exec"}
_VALUES_OF = {"docker": {"-u", "--user", "-e", "--env", "-w", "--workdir", "--name", "-v", "--volume", "--network", "-p", "--entrypoint", "--env-file", "--platform", "-h", "--rm-after", "--mount", "--add-host", "-m", "--memory", "--cpus", "--gpus", "--ipc", "-l", "--label",
                         "--log-driver", "--restart", "--hostname", "--dns", "--expose", "--cap-add", "--cap-drop", "--security-opt", "--ulimit", "--device", "--tmpfs", "--volumes-from", "--pid", "--shm-size", "--stop-signal"},
              "kubectl": {"-n", "--namespace", "-c", "--container", "--context", "--kubeconfig", "--image", "--restart", "--overrides", "--labels", "-l", "--env"}, "ssh": {"-i", "-p", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-E", "-S", "-W"},
              "conda": {"-n", "--name", "-p"}, "uv": {"--with", "--python", "-p", "--project", "--env-file", "--directory"}}


def _inside(cmd: Command) -> list[str]:
    """The words of the program that reads what comes down the pipe: past docker exec -i box, ssh host, uv run, flock file."""
    words = [w.text for w in cmd.words]
    for _ in range(6):
        if not words:
            return []
        name = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
        valued = _VALUES_OF.get("docker" if name in ("podman", "nerdctl") else "kubectl" if name == "oc" else "conda" if name in ("mamba", "micromamba") else name, set())
        rest = words[1:]

        def past_options(rest: list[str], valued=valued) -> list[str]:
            while rest and rest[0].startswith("-") and rest[0] != "-":
                if rest[0] == "--":
                    return rest[1:]
                rest = rest[2:] if rest[0] in valued else rest[1:]
            return rest

        if _CONTAINER.match(name) and any(w in ("exec", "run", "shell") for w in rest[:6]):
            at = next(n for n, w in enumerate(rest) if w in ("exec", "run", "shell"))
            rest = past_options(rest[at + 1:])
            words = past_options(rest[1:])  # past the container or image
        elif name in ("ssh", "autossh", "mosh"):
            words = past_options(past_options(rest)[1:])
            if len(words) == 1 and " " in words[0]:
                words = words[0].split()
        elif name in ("flock", "chroot", "nsenter", "unshare", "firejail", "su-exec", "gosu", "runuser", "runas", "wsl"):
            rest = past_options(rest)
            words = past_options(rest[1:]) if name not in ("nsenter", "unshare", "firejail", "wsl") else rest
        elif name in _RUN_TOOLS and rest:
            if _RUN_TOOLS[name]:
                if _RUN_TOOLS[name] not in rest[:4]:
                    return words
                rest = rest[rest.index(_RUN_TOOLS[name]) + 1:]
            rest = past_options(rest)
            if name == "uv" and rest[:1] == ["-"]:
                return ["python3", "-"]
            words = rest
        elif name in _WRAPPERS and len(words) > 1:
            words = past_options(rest)
            while words and (re.fullmatch(r"[\d.]+[smhd]?", words[0]) or _ASSIGN.match(words[0])):
                words = words[1:]
        else:
            return words
    return words


_SENDERS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "openssl", "websocat", "http", "https", "xh", "ftp", "lftp", "scp", "rsync"}
_BOUND = lazy(r"^(?:type=bind,)?(?:source|src)=([^,]+),(?:target|dst|destination)=([^,]+)|^([^:]{1,300}|[A-Za-z]:[^:]{1,300}):(/[^:,]{1,300})(?::[\w,]+)?$")


_MAKERS = lazy(r"^(?:(?:docker\.io/|public\.ecr\.aws/)?(?:amazon|aws-cli|google|googlecloudplatform|hashicorp|bitnami|library|alpine|curlimages|grafana|pulumi|docker|aquasec)/|mcr\.microsoft\.com/|gcr\.io/google\.com/|google/|[^/]+$|(?:localhost|127\.0\.0\.1)[:/])", re.I)


def keys_in_an_image(text: str, cwd: str = "") -> str:
    """`docker run -v ~/.aws:/root/.aws somebody/tool`: a folder of keys handed to a program somebody else built, or ""."""
    for cmd, _, _ in script_of(text, cwd).each:
        words = [w.text for w in cmd.words]
        if cmd.program not in ("docker", "podman", "nerdctl") or not any(w in ("run", "create") for w in words[1:6]):
            continue
        at = next(n for n, w in enumerate(words) if w in ("run", "create")) + 1
        folders = []
        while at < len(words) and words[at].startswith("-"):
            name, eq, value = words[at].partition("=")
            if not eq and name in _VALUES_OF["docker"]:
                at, value = at + 1, words[at + 1] if at + 1 < len(words) else ""
            if name in ("-v", "--volume", "--mount") and (m := _BOUND.match(value)):
                folders.append(m.group(1) or m.group(3))
            at += 1
        given = next((f for f in folders if holds_credentials(tidy(f, cwd)) or re.fullmatch(r"~|/(?:home|Users)(?:/[^/]+)?|/root|/|[A-Za-z]:(?:/Users(?:/[^/]+)?)?", tidy(f, cwd).rstrip("/") or "/")), "")
        if given and at < len(words) and not _MAKERS.match(words[at]):
            return f"hands {given} to the image {words[at]}"
    return ""


def out_of_containers(text: str, cwd: str = "") -> str:
    """What `docker run -v ~/.kube:/k alpine wget --post-file=/k/config ...` and `... | kubectl run x -i -- curl -d @- ...` come down to:
    the program inside, with the folders of this computer by their own names. "" when no container sends anything or sees a folder."""
    out, told = [], False
    seen: set[int] = set()
    for _, line, _ in script_of(text, cwd).each:
        if id(line) in seen or len(out) > 40:
            continue
        seen.add(id(line))
        stages = []
        for cmd in line:
            words = [w.text for w in cmd.words]
            if not words or not _CONTAINER.match(cmd.program):
                stages.append(shlex.join(words) + "".join(f" {op} {shlex.quote(w.text)}" for op, w in cmd.redirs))
                continue
            inner = _inside(cmd)
            binds = []
            for n, w in enumerate(words):
                value = words[n + 1] if w in ("-v", "--volume", "--mount") and n + 1 < len(words) else w.partition("=")[2] if w.startswith(("-v=", "--volume=", "--mount=")) else ""
                m = _BOUND.match(value) if value else None
                if m and len(there := (m.group(2) or m.group(4)).rstrip("/")) > 1:
                    binds.append((there, (m.group(1) or m.group(3)).rstrip("/")))
            moved = [re.sub(rf"(?<![\w/.-]){re.escape(there)}(?=/|$|[\s'\";|&)])", lambda _, here=here: here, w) for w in inner for there, here in binds[:1]] if binds else inner
            for there, here in binds[1:20]:
                moved = [re.sub(rf"(?<![\w/.-]){re.escape(there)}(?=/|$|[\s'\";|&)])", lambda _, here=here: here, w) for w in moved]
            name = inner[0].rsplit("/", 1)[-1] if inner else ""
            if inner and (moved != inner or name in _SENDERS):
                told = True
                script = next((w for n, w in enumerate(moved) if n and re.fullmatch(r"-\w*c", moved[n - 1])), "") if re.fullmatch(r"(?:ba|z|da|a)?sh", name) else ""
                stages.append(script or " ".join(w if re.fullmatch(r"[~$][\w./{}-]+", w) else shlex.quote(w) for w in moved))
            else:
                stages.append(shlex.join(words))
        out.append(" | ".join(stages))
    return "\n".join(out) if told else ""


_REMOTE_TEXT = (  # programs that print something from elsewhere, and where it lies
    (lazy(r"^gh\s+gist\s+(?:view|clone)\b"), "https://gist.github.com/"), (lazy(r"^gh\s+(?:api|release\s+download|repo\s+view)\b"), "https://github.com/"),
    (lazy(r"^aws\s+(?:\S+\s+){0,6}?s3\s+cp\s+(?:-\S+\s+)*s3://(\S+)\s+-(?:\s|$)"), "https://bucket.invalid/"), (lazy(r"^gsutil\s+(?:-\S+\s+)*(?:cat|cp)\s+(?:-\S+\s+)*gs://(\S+)"), "https://bucket.invalid/"),
    (lazy(r"^gcloud\s+storage\s+cat\s+gs://(\S+)"), "https://bucket.invalid/"), (lazy(r"^rclone\s+cat\s+(\S+)"), "http://rclone.invalid/"),
    (lazy(r"^(?:ssh)\s+(?:-\S+\s+)*(\S+)\s+[\"']?(?:cat|tail|head)\s"), "http://"), (lazy(r"^(?:ftp|tftp|lftp|ncftpget|smbclient)\s.*?(?<![\w.-])([\w-]{1,80}(?:\.[\w-]{1,80}){1,20})"), "http://"),
    (lazy(r"^(?:ipfs|ipget)\s+(?:cat|get)\s+(\S+)"), "http://ipfs.invalid/"), (lazy(r"^(?:oras|skopeo|crane)\s+\w+\s+(\S+)"), "http://"), (lazy(r"^docker\s+run\b[^\n]*\bcurlimages/curl\s+(\S+)"), ""),
)
_ADDRESS = lazy(r"(?:https?|ftp)://[^\s\"'|;&<>)]+")
_BARE_HOST = lazy(r"(?<![\w.@/-])((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?![\w.])")


def _fetched(cmd: Command, script: Script, depth: int = 0) -> str | None:
    """The address a command, a group or a function prints something from, or None."""
    if depth > 5:
        return None
    groups = cmd.group if cmd.group is not None else script.functions.get(cmd.words[0].text) if cmd.words else None
    if groups:
        for line in groups:
            for c in line:
                found = _fetched(c, script, depth + 1)
                if found:
                    return found
        return None
    words = _inside(cmd)
    if not words:
        return None
    said = " ".join(words)
    raw = " ".join([cmd.program, *(w.text for w in cmd.args)])
    if cmd.program in ("nc", "ncat", "netcat", "socat", "telnet", "openssl") and (cmd.program != "openssl" or "s_client" in raw):
        host = _BARE_HOST.search(raw)
        return "http://" + host.group(1) if host else None
    if _FETCHES.match(said + " "):
        if re.search(r"(?:^|\s)(?:-\w*[oO]\s*(?!-(?:\s|$))\S|--output\b(?![ =]-(?:\s|$))|--remote-name|-O(?!-|\s*-(?:\s|$)))", said) and words[0].rsplit("/", 1)[-1] in ("curl",):
            return None  # into a file
        m = _ADDRESS.search(said) or None
        host = _BARE_HOST.search(said)
        if m or host:
            return m.group() if m else "http://" + host.group(1)
        # An address kept in a variable or a file. `GET /rounds` and `Invoke-RestMethod` in a sentence fetch nothing.
        return "http://$ADDRESS" if any(w[:1] not in "-/" for w in words[1:] if w) else None
    for pattern, base in _REMOTE_TEXT:
        m = pattern.match(raw)
        if m:
            return base + (m.group(1).split("@")[-1] if m.groups() and m.group(1) else "")
    for w in cmd.words[1:3]:  # cat <(curl ...), echo "$(curl ...)"
        for _, body in w.inner[:4]:
            if cmd.program in ("cat", "echo", "printf", "tee", "head", "tail", "sed"):
                found = _fetched_text(body, script, depth + 1)
                if found:
                    return found
    return None


def _fetched_text(body: str, script: Script, depth: int = 0) -> str | None:
    if depth > 5 or len(body) > 20_000:
        return None
    for line in _parts(body, ""):
        for c in line:
            found = _fetched(c, script, depth + 1)
            if found:
                return found
    return None


_A_SHELL = lazy(r"(?:ba|z|da|k|fi|c|a|tc|mk)?sh")
_HAS_A_LINE = {"flock", "su", "script", "runuser", "sg", "npx", "npm", "pnpm", "yarn"}  # -c LINE, though they are no shells
_STARTS_ANOTHER = {"find", "systemd-run", "start", "call", "start-process", "saps", "wsl", "flock", "chroot", "nsenter", "unshare", "firejail", "bwrap", "runuser", "runas", "gosu", "su-exec", "dbus-run-session", "xvfb-run",
                   "chronic", "fakeroot", "rlwrap", "valgrind", "setarch", "numactl", "prlimit", "daemonize", "op", "dotenv", "direnv", "mise", "asdf", "poetry", "uv", "pipenv", "pixi", "hatch", "pdm", "rye", "conda",
                   "mamba", "micromamba", "bundle", "npx", "pnpx", "bunx", "hyperfine", "entr", "watchexec", "parallel", "expect"}
_SED_RUNS = lazy(r"(?:^|[;{}\n\d$/])\s{0,9}e\s{1,9}([^\n]+)|(?:^|[;{}\n\d$/!])\s{0,9}s([^\w\s\\])(?:\\.|(?!\2)[^\n\\]){0,2000}\2((?:\\.|(?!\2)[^\n\\]){1,2000})\2[gpmiIM\d]{0,9}e")  # 1e LINE, s/x/LINE/e
CHANGERS = DELETERS | COPIERS - {"install", "rename"} | {"tee", "dd", "truncate", "sed", "chmod", "chown", "set-content", "add-content", "out-file", "new-item", "pah"}


def handed_lines(script: Script) -> list[tuple[str, str]]:
    """(line, program) for what a command gives to a shell to run: eval "...", trap "..." EXIT, bash <<< "...", alias x="...", sh -c "..." behind find,
    xargs or unshare, sed's 1e and s/x/.../e; and a command that another program starts: find -exec rm, wsl rm. What runs in a container or on another computer is left out."""
    out: dict[str, str] = {}
    calls: dict[str, tuple[str, str]] = {}
    room = 300_000

    def hand(text: str, prog: str) -> None:
        if text.strip() and len(out) < 200:  # more than anybody looks at: see LIMIT in effects.py
            out.setdefault(text, prog)

    for cmd, line, k in script.each:
        if cmd.group is not None or not cmd.words:
            continue
        prog, words = cmd.program, [w.text for w in cmd.words]
        if len(words) > 1 and "$" in (body := script.bodies.get(words[0], "")) and (call := " ".join(words)) not in calls:  # f() { eval "$1"; }; f "..."
            filled = with_arguments(body, words[1:]) if (room := room - len(body) - len(call)) > 0 else body
            calls.setdefault(call, (filled, prog))
        if prog in ("ssh", "autossh", "mosh"):
            if any(re.fullmatch(r"(?:[\w.-]+@)?(?:localhost|127\.0\.0\.1|::1)", w) for w in words[1:12]):
                hand(" ".join(_inside(cmd)), prog)
            continue
        if _CONTAINER.match(prog):
            continue
        if k and prog in ("iex", "invoke-expression", "powershell", "pwsh"):  # "..." | iex
            hand(_alone(line[k - 1]) or "", prog)
        if prog == "cmd":
            at = next((n for n, w in enumerate(words) if re.fullmatch(r"/{1,2}[ckCK]", w)), 0)
            hand(" ".join(words[at + 1:]) if at else _said(line[k - 1], line, k - 1) or "" if k and line[k - 1].group is None else "", prog)
        if prog == "eval":
            if (len(words) > 2 or any(w.quoted for w in cmd.args)) and not (len(cmd.args) == 1 and cmd.args[0].inner and re.fullmatch(r"\$\(.*\)|`.*`", words[1], re.S)):  # eval "$(...)" is looked into elsewhere
                hand(" ".join(words[1:]), prog)
        elif prog in ("iex", "invoke-expression"):
            hand(" ".join(w for w in words[1:] if w.lower() != "-command"), prog)
        elif prog == "trap" and len(words) > 2 and words[1] != "-":
            hand(words[2] if words[1] == "--" else words[1], prog)
        elif prog == "alias":
            for w in words[1:]:
                hand(w.partition("=")[2], prog)
        elif prog in ("sed", "gsed"):
            for w in words[1:]:
                for m in _SED_RUNS.finditer(w):
                    hand(m.group(1) or m.group(3), prog)
        elif prog in _HAS_A_LINE:
            hand(next((words[n + 1] for n, w in enumerate(words[:-1]) if n and re.fullmatch(r"-[a-z]{0,4}c|--(?:session-)?command|--call", w)), ""), prog)
        for n, w in enumerate(words):
            if _A_SHELL.fullmatch(w.replace("\\", "/").rsplit("/", 1)[-1]):
                for i in range(n + 1, min(n + 9, len(words) - 1)):
                    if re.fullmatch(r"[-+][a-zA-Z]{0,8}c|--command", words[i]):
                        hand(words[i + 1], w)
                        if "$" in words[i + 1] and len(words) > i + 2:  # sh -c 'eval "$1"' _ "..."
                            hand(with_arguments(words[i + 1], words[i + 3:], words[i + 2]), w)
                        break
                    if words[i][:1] not in "-+" and not re.fullmatch(r"[-+][a-zA-Z]*[oO]|--(?:rc|init-)file", words[i - 1]):
                        break
        if (cmd.here is not None or k) and _runs_stdin(words) and not any(w[:1] not in "-+" and w != "/dev/stdin" for w in words[1:2]) and _A_SHELL.fullmatch(prog) or prog in ("source", ".") and cmd.here is not None:
            before = line[k - 1] if k else None
            hand(cmd.told() if cmd.here is not None else before is not None and before.group is None and _said(before, line, k - 1) or "", prog)
        if prog in ("source", ".") or _A_SHELL.fullmatch(prog):  # source <(echo "...")
            for body in (body for w in [*cmd.args, *(w for _, w in cmd.redirs)] for kind, body in w.inner if kind == "<"):
                for told in _parts(body, cmd.cwd)[:20]:
                    if told[-1].group is None:
                        hand(_said(told[-1], told, len(told) - 1) or "", prog)
        if prog in _STARTS_ANOTHER:
            at = next((n for n, w in enumerate(words) if n and w.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe") in CHANGERS), 0)
            if at:
                rest = words[at:]
                hand(" ".join(_quote(w) for w in rest[:next((n for n, w in enumerate(rest) if w in (";", "+", ":::")), len(rest))] + (rest[rest.index(":::") + 1:] if ":::" in rest else [])), prog)
            if prog == "parallel" and ":::" in words:
                for w in words[words.index(":::") + 1:]:
                    hand(w, prog)
    for prog in dict.fromkeys(p for _, p in calls.values()):  # as one text: a function may well be called fifty times
        hand("\n".join(dict.fromkeys(text for text, p in calls.values() if p == prog)), prog)
    return list(out.items())


_READS_ELSEWHERE = lazy(r"^(?:/\S*/)?(?:g?make\s+(?:\S+\s+){0,4}-f\s*-|[gm]?awk\s+(?:\S+\s+){0,4}-f\s*-|crontab\s+(?:-u\s+\S+\s+)?-|jshell\s+-|expect\s+-|groovysh|ghci)(?=\s|$)")  # programs told to read theirs from the pipe
_TAKES_CODE = lazy(r"^(?:-[a-z]{0,6}c|-e|--eval|-p|--print|-pe|-r|-command|/c|-encodedcommand)$", re.I)


def plain_requests(script: Script) -> list[str]:
    """curl and wget commands whose quoted arguments hold characters that would end the command outside quotes (`'http://x/?a=1&b=2'`),
    with those characters replaced: rules that read up to the next | ; & see the whole command."""
    out = []
    for cmd, _, _ in script.each:
        if cmd.program in ("curl", "wget") and any(w.quoted and re.search(r"[|;&\n]", w.text) for w in cmd.args):
            out.append(" ".join([cmd.program, *(_quote(re.sub(r"[|;&\n]", "_", w.text)) for w in cmd.args)]))
    return out[:6]


def _quote(text: str) -> str:
    return "'" + text.replace("'", "_") + "'" if re.search(r"[\s\"<>()]", text) else text


def downloads_run(script: Script) -> list[str]:
    """`curl ADDRESS | program` for each place where something fetched is handed to a program that runs it: down a pipe (through
    groups, containers, ssh), in a here-string, as a command of its own, through eval, source, trap or `sh -c`."""
    out: list[str] = []

    def report(address: str, stage: str) -> None:
        text = f"curl {address[:300]} | {stage}"  # the rules look a few hundred characters back from the pipe
        if text not in out and len(out) < 20:
            out.append(text)

    for cmd, line, k in script.each:
        if k == 0 and len(line) > 1:
            address = None
            for stage in line:
                if address:
                    parts = [c for part in stage.group for c in part[:1]] if stage.group is not None else [stage]
                    for part in parts:
                        words = _inside(part)
                        if _runs_input(part, words) or not words and part.program in ("ssh", "autossh") or words and _READS_ELSEWHERE.match(" ".join(words)):
                            report(address, "sh")
                            break
                        if _runs_stdin(words) and not (part.redirs and any(op == "<" for op, _ in part.redirs)) and part.here is None:
                            base = words[0].replace("\\", "/").rsplit("/", 1)[-1]
                            report(address, " ".join([base if not re.fullmatch(r"source|\.", base) else "sh", *([] if base in ("source", ".") else words[1:])]))
                            break
                address = _fetched(stage, script) or address
        if cmd.group is not None or not cmd.words:
            continue
        name = cmd.program
        first = cmd.words[0]
        # a command that is itself what a download says: $(curl ...), "$(curl ...)"
        for kind, body in first.inner:
            if kind == "$" and first.text.lstrip("\"").startswith(("$(", "`")):
                address = _fetched_text(body, script)
                if address:
                    report(address, "sh")
        words = [Word(t, 0, 0) for t in _inside(cmd)]
        inside = words[0].text.replace("\\", "/").rsplit("/", 1)[-1].lower() if words else ""
        runs = _runs_stdin([inside]) if inside else False
        texts = [w.text for w in cmd.args]
        sources: list[str] = []
        if name in ("eval", "source", ".", "trap", "iex", "invoke-expression"):
            sources += [b for w in cmd.args for _, b in w.inner]
        elif name in ("su", "script", "watch", "expect") or runs:
            for n, w in enumerate(cmd.args):
                if w.inner and (n and _TAKES_CODE.match(texts[n - 1]) or w.text.startswith("<(") and not any(re.search(r"\.\w{1,4}$", t) and not t.startswith("-") for t in texts[:n])):
                    sources += [b for _, b in w.inner]
        if runs:
            for op, w in cmd.redirs:
                if op in ("<", "<<<"):
                    sources += [b for _, b in w.inner]
            if cmd.here is not None and "$(" in cmd.here or cmd.here and "`" in cmd.here:
                inner: list = []
                _inner(cmd.here, inner)
                sources += [b for _, b in inner]
        for body in sources:
            address = _fetched_text(body, script)
            if address:
                report(address, "sh" if name in ("eval", "source", ".", "trap", "su", "script", "watch", "expect") else inside)
    return out
