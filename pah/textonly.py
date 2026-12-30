"""Texts that a command only writes down: the page a here-document puts into a file, the message of a commit, what is shown on the screen.

A README that says `curl ... | sh` runs nothing by being written, so such a text is blanked before the rules for commands read the line
it stands in. That must never hide anything that runs. A text is blanked only when all that is done with it, and with the file it goes
to, is known to run nothing; whatever else stays as it is and is judged as if it were run. A script that is written here is judged when
it is started, and what is put into a file that steers an agent is judged as the file tool's writes are: its text is given back as well.

written_down() does it for a line of a Unix shell and of PowerShell, and for one that is handed to another shell: bash -c "...".
"""
from __future__ import annotations

import os
import re
from bisect import bisect_right
from functools import lru_cache

from .cmdread import _ASSIGN, _A_SHELL, _MESSAGE, _PRINTS, Command, Script, Word, _alone, _flat, document_in, put_into, script_of, touched
from .lazyre import lazy, once
from .places import runs_later, tidy
from .shellfold import _CARET_ENDS, _READS_STDIN

_DOCUMENT = lazy(r"\.(?:md|mdx|markdown|txt|rst|adoc|html?|org|tex)$|(?:^|/)(?:README|LICENSE|CHANGELOG|CONTRIBUTING|NOTES)$", re.I)
_POWERSHELL = {"powershell", "pwsh"}


def _waits(name: str, cwd: str, page: bool = False) -> bool:
    """A file that lies there until somebody starts it by name. page: it is known to be a page, so its name need not say so."""
    from .guard import GLOBAL_AGENT_FILES, PROJECT_AGENT_FILES

    path = tidy(name, cwd)
    return not re.search(r"[$`*?<>(]|^/dev/|^/etc/|^/proc/", name) and not runs_later(path) and not GLOBAL_AGENT_FILES.search(path) and not PROJECT_AGENT_FILES.search(path) and (page or bool(re.search(r"\.\w{1,8}$", name))) \
        and not re.search(r"(?:^|/)(?:package\.json|setup\.(?:py|cfg)|conftest\.py|\.?[\w.-]*rc(?:\.\w+)?)$|/\.git/|\.pth$", path)


def _steers(name: str, cwd: str) -> bool:
    """A file that an agent reads by itself."""
    from .guard import GLOBAL_AGENT_FILES, PROJECT_AGENT_FILES, instruction_name

    path = tidy(name, cwd)
    return bool(GLOBAL_AGENT_FILES.search(path) or PROJECT_AGENT_FILES.search(path) or instruction_name(path))


# ------------------------------------------------------------------------------------------ what is done with a file

# Programs that look at a file, keep it or say something about it. They run nothing that stands in it and write it to no other file.
_KEEPS = {"git", "gh", "glab", "cat", "head", "tail", "wc", "ls", "dir", "stat", "file", "grep", "egrep", "fgrep", "rg", "diff", "cmp", "test", "[", "[[", "echo", "printf", "du", "tree", "touch", "chmod",
          "rm", "md5sum", "sha256sum", "sha1sum", "sha512sum", "cksum", "shasum", "cut", "nl", "sed", "sort", "tac", "fold", "fmt", "column", "less", "more", "realpath", "basename", "dirname", "get-content", "gc", "type", "select-string", "sls", "get-item", "gi", "test-path", "get-childitem", "gci", "remove-item", "write-output",
          "write-host", "measure-object", "select-object", "out-null", "join-path", "split-path", "resolve-path"}
_KEEPS_IF = {"git": {"add", "commit", "diff", "status", "log", "show", "restore", "rm", "blame", "ls-files", "check-ignore", "reset", "stage", "hash-object", "annotate"}, "gh": {"pr", "issue", "release", "gist"}, "glab": {"mr", "issue", "release"}}
_CHECKERS = {"prettier", "markdownlint", "markdownlint-cli", "markdownlint-cli2", "remark", "textlint", "vale", "cspell"}  # of pages: they run what stands in their own settings
_QUIET = {"gh", "glab", "wc", "ls", "stat", "file", "test", "[", "[[", "du", "touch", "chmod", "rm", "md5sum", "sha256sum", "shasum", "test-path", "get-item", "remove-item"}  # of these: what does not print what stands in it
_PLAIN_PATH = lazy(r"(?!-)[\w./~@+:-]{1,400}")
_SAYS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "write-output", "write-host", "select-string", "sls"}
_COPIES = {"cp", "mv", "copy-item", "move-item", "copy", "move", "rename-item", "rni", "ren"}
_PUTS = {"set-content", "sc", "add-content", "ac", "out-file", "new-item", "ni", "tee-object"}  # of PowerShell
_WRITES = (">", ">>", ">|", "&>", "&>>")
_A_PATH = lazy(r"(?!-)[\w./~@+=\\:-]{1,400}|--[a-z-]{0,20}file=[\w./~@+\\:-]{1,400}")
_NAMES = lazy(r"[\w.+-]+")
_SOME_PATHS = lazy(r"(?!-)[\w./~@+\\:*?${}\[\]-]{1,400}")
_SED_LOOKS = lazy(r"(?:\d{1,9}|\$)(?:,(?:\d{1,9}|\$))?[pdq]|s([/|#,])(?:(?!\1)[^\n;\\]|\\[^\n]){0,400}\1(?:(?!\1)[^\n;\\]|\\[^\n]){0,400}\1[gpI\d]{0,4}")  # 1,20p and s/a/b/g; no w and no e
_A_VALUE = lazy(r"\$(?:\{(\w{1,80})[^{}\n]{0,200}\}|(\w{1,80}|[@*#?!$-]))")
_AN_ANSWER = lazy(r"\$\([^()]{0,400}\)|`[^`]{0,400}`")
_LISTS_IT = r"(?i)(?<![\w-])(?:files|readme|include|exclude|ignore|nav|docs|data|license-files)[\"']?\s{0,9}[:=]\s{0,9}(?:\{[^{}]{0,300}|\[[^\[\]]{0,2000})?[\"'](?:\./)?"


def one_spelling(text: str, names: set[str] | None = None) -> str:
    """README.md and readme.md are one file on Windows and on most Macs: a name with an ending, or one of a page, as it was written first. No letter changes its place.
    names: only these, in small letters."""
    if text == text.lower():
        return text
    first: dict[str, str] = {}
    for w in _NAMES.findall(text):
        if (w.lower() in names) if names is not None else ("." in w or _DOCUMENT.search(w)):
            first.setdefault(w.lower(), w)
    said = _NAMES.sub(lambda m: first.get(m.group().lower(), m.group()), text) if first else text
    return said if len(said) == len(text) else text


def _only_keeps(cmd: Command, line: list[Command], name: str, by: Word | None = None, outer: tuple = (), fixed=str, keeps=_KEEPS) -> bool:
    """git add README.md, wc -l README.md, cat README.md | head: nothing of the page is run, and it gets no other name. by: the wildcard or variable that stands for it.
    outer: the pipelines around this one, { cat README.md; } | head. fixed: fills in the names in a path that are known."""
    prog, words = cmd.program, [w.text for w in cmd.args if w.text[:1] != "-"]
    if prog in ("npx", "pnpx", "bunx", "pnpm", "yarn"):
        prog, words = next(((w.split("@")[0], words[n + 1:]) for n, w in enumerate(words) if w not in ("exec", "dlx")), ("", []))
        if prog not in _CHECKERS:
            return False
    if prog == "tee":  # more text for the same page
        return (line[-1] is cmd or line[-2:][0] is cmd and line[-1].program == "out-null") and all(w.replace("\\", "/").rsplit("/", 1)[-1] == name for w in words)
    if prog in _PUTS:  # the page itself, or another one that mentions it
        files = put_into(cmd)[0]
        return (line[-1] is cmd or line[-2:][0] is cmd and line[-1].program == "out-null") and bool(files) and (all(_DOCUMENT.search(f) for f in files) or not any(name in w.text for w in cmd.args if w.text not in files and not any(f.endswith("/" + w.text) for f in files)))
    if prog in _COPIES:  # a page to the same name in another folder
        return (by is None and len(line) == 1 and bool(_DOCUMENT.search(name)) and all(w.replace("\\", "/").rsplit("/", 1)[-1] in (name, "") for w in words)
                and all(_waits(w.rstrip("/\\") + "/" + name if w[-1:] in "/\\" else w, cmd.cwd, page=True) for w in words))
    shown = _alone(cmd) is not None  # 'a text' | Set-Content README.md
    if prog in _CHECKERS and not _DOCUMENT.search(name) or prog not in _CHECKERS and prog not in keeps and not shown or prog in _KEEPS_IF and (words or [""])[0] not in _KEEPS_IF[prog]:
        return False
    if prog == "sed" and not _SED_LOOKS.fullmatch((words or [""])[0]) or prog == "rg" and any(w.text.startswith("--pre") for w in cmd.args) or prog == "sort" and any(re.match(r"-\w*[oT]|--[oct]", w.text) for w in cmd.args):
        return False
    for other, holds in [*((c, c is cmd) for c in line), *((c, c is part[n]) for part, n in outer for c in part[n:])]:
        into = put_into(other)[0] if other.program in _PUTS else [w.text for w in other.args if w.text[:1] != "-"] if other.program == "tee" else []
        if not holds and (other.group is not None or other.program not in keeps and not (into and all(name in w for w in into)) and not (other.program in ("tr", "uniq") and not re.search(r"[./]", "".join(w.text for w in other.args)))) \
                or "xargs" in other.wrapped or any(op in _WRITES and w.text != "/dev/null" and name not in w.text for op, w in other.redirs):
            return False
    return prog in _SAYS or shown or (bool(_SOME_PATHS.fullmatch(by.text)) if by else all(_A_PATH.fullmatch(fixed(w.text)) for w in Script.words_of(cmd) if name in w.text))


class _Uses:
    """What a command does with the files it writes: by their names, by a wildcard, by a variable or a loop that may stand for them."""

    MOST = 60_000  # comparisons, for all files together: a command with more of them is judged with its texts in it

    def __init__(self, script: Script, keeps=_KEEPS) -> None:
        self.work, self.keeps = 0, keeps
        self.script, self.around = script, _around(script)
        self.inside = {id(c) for body in script.functions.values() for part in body for c, _, _ in _flat(part)}  # what these print goes wherever the function's output goes
        self.one: dict[str, str] | None = None
        self.values: dict[str, list[str]] = {}
        self.each = [(cmd, line) for cmd, line, _ in script.each]
        self.own = {"eval", "source", ".", "iex", "invoke-expression", "&", "cmd", *_POWERSHELL, *script.functions}
        for cmd, _ in self.each:
            if len(cmd.words) > 2 and cmd.words[1].text == "in":  # for f in *.md
                self.values.setdefault(cmd.words[0].text, []).extend(w.text for w in cmd.words[2:])
            for w in cmd.sets:
                if m := _ASSIGN.match(w.text):
                    self.values.setdefault(re.split(r"[+=\[]", w.text, maxsplit=1)[0], []).append(w.text[m.end():])
        self.words: list[tuple[Command, list[Command], Word, list[str]]] = []  # what a word may stand for, where it is not what it says
        for cmd, line in self.each:
            if len(cmd.words) > 1 and cmd.words[1].text == "in":
                continue
            runs = any(self.is_shell(c.program) for c in line)
            for n, w in enumerate(self.given(cmd)):
                if "$" in w.text or "`" in w.text or re.search(r"[*?\[]", w.text):
                    self.words.append((cmd, line, w, self.stands_for(w.text, runs or n == 0 and bool(cmd.words))))
        self.starts, parts, at = [], [], 0
        for cmd, _ in self.each:  # one text to look for names in, and where each command begins in it
            self.starts.append(at)
            parts.append("\n".join([*(w.text for w in self.given(cmd)), cmd.here or ""]))
            at += len(parts[-1]) + 1
        self.said = "\n".join(parts)
        # ls | xargs sh, sh $(ls), find . -exec sh {} +; exec > >(sh): what is printed goes elsewhere from here on; alias cat=sh
        self.whatever = any(cmd.program == "exec" and cmd.redirs and not cmd.args or cmd.program == "alias" and any("=" in w.text for w in cmd.args) or cmd.program == "hash" and cmd.args or _READS_STDIN.match(cmd.program) and ("xargs" in cmd.wrapped or any(w.inner for w in cmd.args))
                            or cmd.program == "find" and any(_READS_STDIN.match(w.text.rsplit("/", 1)[-1]) for w in cmd.args) for cmd, _ in self.each)

    def is_shell(self, name: str) -> bool:
        return name in self.own or bool(_A_SHELL.fullmatch(name))

    @staticmethod
    def given(cmd: Command) -> list[Word]:
        return [*cmd.words, *cmd.sets, *(w for op, w in cmd.redirs if op not in _WRITES)]

    def stands_for(self, text: str, unknown: bool) -> list[str]:
        """Wildcards for what a word may be. unknown: a variable that nobody has set here counts as any name."""
        out = [_AN_ANSWER.sub("*", text)]
        for _ in range(3):
            if not (m := next((m for t in out for m in _A_VALUE.finditer(t)), None)):
                break
            known = self.values.get(m.group(1) or m.group(2))
            out = [t.replace(m.group(), v) for t in out for v in (known[:40] if known else ["*"] if unknown else [""])][:200]
        return [_A_VALUE.sub("*", _AN_ANSWER.sub("*", t)).replace("\\", "/") for t in out]

    def fixed(self, text: str) -> str:
        """The name of a file with the names in it filled in that get one plain value in the whole command: F=README.md; cat > "$F"."""
        return re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda m: self.given_once().get(m.group(1) or m.group(2), m.group()), text) if "$" in text else text

    def given_once(self) -> dict[str, str]:
        if self.one is None:
            self.one = {}
            for name, values in self.values.items() if all(_Names.harmless(cmd) for cmd, _ in self.each) and not _IN_PASSING.search(self.script.text) else ():
                if len(values) == 1 and _PLAIN_PATH.fullmatch(values[0]) and len(re.findall(rf"(?<![\w$])(?<!\$\{{){re.escape(name)}(?!\w)", self.script.text)) == 1:
                    self.one[name] = values[0]
        return self.one

    def passed_on(self, cmd: Command, line: list[Command], name: str) -> list[tuple[str, Command]] | None:
        """The other pages that get what stands in this one: cp README.md docs/intro.md, cat a.md b.md > all.md. None when anything else is done with it."""
        words = [self.fixed(w.text) for w in cmd.args if w.text[:1] != "-"]
        if cmd.program in _COPIES:
            if cmd.redirs or len(line) > 1 or len(words) < 2 or not all(map(_A_PATH.fullmatch, words)) or not all(re.fullmatch(r"-[finvpaRruf]{1,6}|-Force|--(?:force|verbose|preserve|update|no-clobber)", w.text) for w in cmd.args if w.text[:1] == "-"):
                return None
            into = [(self.fixed(words[-1]), cmd)]
            if not re.search(r"\.\w{1,8}$", words[-1]):  # a folder; what has no ending may be a hook or a program
                if not self.is_folder(words[-1], cmd.cwd):
                    return None
                into = [(words[-1].rstrip("/\\") + "/" + name, cmd)]
        else:
            k = next((n for n, c in enumerate(line) if c is cmd), 0)
            into = [(self.fixed(path), c) for path, c in _goes(cmd, line, k, self.around, self.script, id(cmd) not in self.inside, True) or ()]
        return None if not into or any(_steers(path, c.cwd) or not _waits(path, c.cwd) for path, c in into) else into

    def is_folder(self, name: str, cwd: str) -> bool:
        """Whether a name without an ending is a folder: this command makes it, or it is there."""
        path = tidy(name, cwd).rstrip("/")
        return any(cmd.program == "mkdir" and any(tidy(w.text, cmd.cwd).rstrip("/") == path for w in cmd.args) for cmd, _ in self.each) or bool(cwd) and os.path.isdir(path)

    def naming(self, name: str) -> list[tuple[Command, list[Command]]]:
        """The commands in whose words, or in the text they are given, a name stands."""
        out, at = [], self.said.find(name)
        while at >= 0 and self.work < self.MOST:
            self.work += 1
            n = bisect_right(self.starts, at) - 1
            out.append(self.each[n])
            at = self.said.find(name, self.starts[n + 1]) if n + 1 < len(self.starts) else -1
        return out

    def may_run(self, path: str, writers: list[Command], seen: tuple[str, ...] = ()) -> bool:
        """Whether something is done with a file that has been written other than looking at it or keeping it. seen: the names it had before."""
        from fnmatch import fnmatchcase

        at, _, name = path.replace("\\", "/").rpartition("/")
        if self.whatever or len(seen) > 5 or not name:
            return True
        folders = {tidy(at or ".", writers[-1].cwd)} if writers else set()
        for cmd, line in self.naming(name):
            if any(cmd is w for w in writers):
                continue
            if not cmd.words and cmd.sets and not cmd.redirs and all(re.split(r"[+=\[]", w.text, maxsplit=1)[0] in self.given_once() for w in cmd.sets):
                continue  # F=README.md: what is done with "$F" is looked at below
            if any(name in w.text for w in self.given(cmd)):
                if id(cmd) in self.inside and cmd.program not in _QUIET and not (cmd.program == "git" and cmd.args and cmd.args[0].text in ("add", "commit", "stage", "rm", "restore", "reset", "status")):
                    return True
                if not _only_keeps(cmd, line, name, None, self.around.get(id(cmd), ()), self.fixed, self.keeps):
                    if (more := self.passed_on(cmd, line, name)) is None or any(p not in seen and p != path and self.may_run(p, [c, cmd], (*seen, path)) for p, c in more):
                        return True
                    continue
                if cmd.program in _COPIES:
                    folders |= {tidy(w.text if w.text[-1:] in "/\\" else w.text.replace("\\", "/").rpartition("/")[0] or ".", cmd.cwd) for w in cmd.args} | {tidy(w.text, cmd.cwd) for w in cmd.args}
            if cmd.here and name in cmd.here and not self.only_says(cmd, line, name):
                return True
        self.work += sum(len(patterns) for *_, patterns in self.words) if self.work < self.MOST else 0
        if self.work >= self.MOST:
            return True
        for cmd, line, w, patterns in self.words:
            for pattern in patterns if not any(cmd is w for w in writers) else ():
                where, _, last = pattern.rpartition("/")
                if fnmatchcase(name, last) and ("*" in where or "$" in at or not writers or tidy(where or ".", cmd.cwd) in folders) and (id(cmd) in self.inside and cmd.program not in _QUIET or not _only_keeps(cmd, line, name, w, self.around.get(id(cmd), ()), keeps=self.keeps)):
                    return True
        return False

    @staticmethod
    def only_says(cmd: Command, line: list[Command], name: str) -> bool:
        """Another page that mentions it, or a list of the files of a package."""
        into = [w.text for c in line for op, w in c.redirs if op in _WRITES] + [w.text for w in line[-1].args if line[-1].program == "tee" and w.text[:1] != "-"]
        if not into or cmd.program not in ("cat", "tee", "sponge", ""):
            return False
        return all(_DOCUMENT.search(w) for w in into) or (all(re.search(r"\.(?:json|toml|ya?ml|cfg|ini|in)$", w) for w in into)
                                                         and len(re.findall(_LISTS_IT + re.escape(name) + r"[\"']", cmd.here or "")) == (cmd.here or "").count(name))


@lru_cache(maxsize=8)
def uses_of(script: Script) -> _Uses:
    return _Uses(script)


# ------------------------------------------------------------------------------------------ PowerShell

_SHOWS = frozenset("write-output write echo write-host write-verbose write-information write-debug write-warning write-error out-host out-default out-null out-string get-date get-content gc cat type get-item gi test-path"
                   " join-path split-path resolve-path rvpa convert-path get-location gl pwd select-object select sort-object sort measure-object measure where-object where ? foreach-object % foreach select-string sls"
                   " convertto-json convertfrom-json convertto-html format-table ft format-list fl get-childitem gci ls dir new-guid get-random get-unique compare-object".split())
_WRITERS = frozenset("set-content sc add-content ac out-file new-item ni".split())
_LISTS = frozenset("get-childitem gci ls dir".split())
_FINDS = frozenset("get-item gi resolve-path rvpa convert-path join-path".split())
_READS_BACK = frozenset("get-content gc cat type select-string sls import-csv import-clixml".split())
_TELLS = frozenset(("git", "gh", "glab", "hub", "jj", "svn", "hg"))  # -m "..." and --body "...": a message
_SAID_THERE = _SHOWS | _WRITERS | _TELLS | {"tee", "tee-object"}
_FROM_THE_PIPE = lazy(r"(?:-F|--file|--body-file|--notes-file|--description-file)(?:=?-$|$)")
_KEEPS_A_COPY = lazy(r"-(?:outv\w*|ov|pipelinev\w*|pv|informationv\w*|iv|errorv\w*|ev|warningv\w*|wv|passt\w*|st|stream)$", re.I)  # -OutVariable x: the text goes on under another name
_LOOKS_AT_ITSELF = lazy(r"\bMyInvocation\b|\bExecutionContext\b|\bGet-(?:History|PSCallStack|Variable)\b|\bgv\b|\bvariable:|PSVariable\b|\bPSBoundParameters\b|\bStart-Transcript\b", re.I)
_WORKS_OUT = lazy(r"-(?:[ci]?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split)|join|f|is|isnot|as|and|or|xor|not|band|bor|bxor|bnot|shl|shr)", re.I)
_ENCODING = lazy(r"(?:system\.)?(?:text\.)?\w{0,20}encoding", re.I)
_HAS_A_TEXT = lazy(r"['\"\u2018-\u201e][^'\"\u2018-\u201e]*\s")
_HERE = lazy(r"\$(?:PWD|\{PWD\})(?:\.Path)?[/\\]", re.I)
_ITS_PART = lazy(r"(?:full|base)?name|extension|length|count|last\w{5,12}|creationtime|line|path|value|key|-(?:begin|process|end)", re.I)
_ITS_NAME = lazy(r"\$(\w{1,80}|\{\w{1,80}\})\.(?:(?:full|base)?name|(?:ps|literal)?path|directory|value|source|definition)\b", re.I)  # $_.FullName: any file


class _Flow:
    """What becomes of each text that stands in a PowerShell command, as far as its reader (psread.py) can tell."""

    def __init__(self, text: str, reader, shown: bool) -> None:
        self.text, self.reader, self.shown = text, reader, shown  # shown: what a line leaves goes to the screen, and nobody runs it
        self.steps = sorted(reader.steps, key=lambda s: (s.begin, -s.end))
        self.begins = [s.begin for s in self.steps]
        self.over: list[int] = []  # the step around each step
        around: list[int] = []
        for n, s in enumerate(self.steps):
            while around and self.steps[around[-1]].end < s.end or around and self.steps[around[-1]].end <= s.begin:
                around.pop()
            self.over.append(around[-1] if around else -1)
            around.append(n)
        self.files: list[str] = []
        self.told = [self.kind(s) for s in self.steps]  # ("ends" | "value" | "other", where in it a text ends well)
        self.mixed = [False] * len(self.steps)  # whether something in it does what nobody can tell
        for n, (kind, _) in enumerate(self.told):
            while kind == "other" and n >= 0 and not self.mixed[n]:
                self.mixed[n] = True
                n = self.over[n]
        self.bad = {key for key in reader.given_to if ":" in key or key in ("?", "ofs", "psdefaultparametervalues", "args", "input")}
        goes: dict[str, set[str]] = {}
        self.each = any(key in ("_", "psitem") for _, key in reader.mentions)  # what comes down a pipe, one by one
        for at, key in reader.mentions:
            key = "_" if key == "psitem" else key
            to = self.ends(at) if at >= 0 else None
            if to is None:
                self.bad.add(key)
            for name in to or ():
                goes.setdefault(name, set()).add(key)
        todo = list(self.bad)
        while todo:
            for key in goes.get(todo.pop(), ()):
                if key not in self.bad:
                    self.bad.add(key)
                    todo.append(key)

    # ---------------------------------------------------------------- names of files

    def path_of(self, words, depth: int = 0) -> str:
        """What is known of a file's name: `$dir/README.md` where nobody can tell what $dir is."""
        out = ""
        for w in words:
            if w.sign or w.block:
                return "$_"
            if w.items is not None:
                same = all(len(self.reader.given_to.get(key, [])) < 2 for at, key in self.reader.mentions if w.at[0] <= at < w.at[1])
                out += w.items[0] if len(w.items) == 1 and same else "$_"
            elif w.quoted or w.parts != [("is", "+")]:
                out += "".join(said if kind == "is" else self.named(said, depth) if kind == "name" else "$_" for kind, said in w.parts) + ("/" + w.leaf if w.leaf else "")
        return out

    def named(self, name: str, depth: int) -> str:
        from .psread import _HOME, _key

        key = _key(name)
        given = self.reader.given_to.get(key, [])
        if len(given) == 1 and given[0] and len(given[0]) == 1 and depth < 5:
            part = given[0][0]
            if self.reader.named(part) == "join-path":
                return "$_/" + (self.reader.given(part)[0] or ["$_"])[-1].replace("\0", "$_")
            return "$" + key if self.reader.starts(part) else self.path_of(part.words, depth + 1)
        return "~" if key in _HOME and not given else "." if key == "pwd" and not given else "$" + key

    def puts(self, words) -> list[str] | None:
        """The files that a cmdlet which writes is given. None when it does something with the text besides."""
        paths, leaf, kind, given = [], "", "", 0
        for w in words:
            if w.sign or w.block:
                return None
            option = w.parts[0][1] if len(w.parts) == 1 and w.parts[0][0] == "is" and not w.quoted else ""
            if re.match(r"-[A-Za-z]", option):
                kind = next((what for pattern, what in ((r"-(?:p(?:ath|spath)?|lit\w*|lp|filep\w*)$", "path"), (r"-(?:va\w*|inp\w*)$", "text"), (r"-na\w*$", "leaf"), (r"-(?:it\w*|ty\w*)$", "type"),
                                                        (r"-(?:enc\w*|wid\w*|errora\w*|ea|warninga\w*|wa)$", "skip"), (r"-(?:f|fo\w*|a|app\w*|no\w*|v|verb\w*)$", "")) if re.match(pattern, option, re.I)), "?")
                if kind == "?":
                    return None
                continue
            if kind == "type" and self.path_of([w]).lower() not in ("file", "f"):
                return None
            if kind == "path" or not kind and not given and not paths:
                paths.append(self.path_of([w]))
            elif kind == "leaf":
                leaf = self.path_of([w])
            elif not kind:
                given += 1
            kind = ""
        if leaf:
            paths = [p + "/" + leaf for p in paths] or [leaf]
        return paths if paths and given < 2 else None

    # ---------------------------------------------------------------- what a line does

    def kind(self, step) -> tuple[str, list[tuple[int, int]] | None]:
        from .psread import _apart

        other = ("other", None)
        if step.method:
            if step.method == "writes" and (path := self.path_of(step.path)):
                self.files.append(path)
                return ("ends", None) if _is_page(path) else other
            return ("value", None) if step.method == "looks" else other
        kind, files, only = "value", [], None
        for part in step.line or ():
            if not part.words:
                continue
            if part.called and (len(part.words) > 1 or not part.words[0].block or part is not step.line[0]) or kind == "ends" and self.reader.named(part) != "out-null":  # nothing comes behind what puts a text away
                return other
            words, taken = [], iter(_apart(part.words) if self.reader.starts(part) else part.words)  # -Path:a.ps1
            for w in taken:
                if ">" in w.sign and "&" not in w.sign[1:]:  # @'...'@ > README.md
                    if (to := next(taken, None)) is None:
                        return other
                    if (path := self.path_of([to])).lower() not in ("$null", "nul", "/dev/null"):
                        files.append(path)
                        kind = "ends"
                elif not w.sign or w.sign == "," or ">" in w.sign:
                    words.append(w)
                else:
                    return other
            part = type(part)(words)
            said = [w.parts[0][1] if len(w.parts) == 1 and w.parts[0][0] == "is" and not w.quoted else "" for w in words]
            if not words or not self.reader.starts(part):
                if any(re.match(r"-[A-Za-z]", s) and not _WORKS_OUT.fullmatch(s) for s in said):
                    return other
                continue
            name = self.reader.named(part)
            if any(_KEEPS_A_COPY.match(s) for s in said[1:]):
                return other
            if name in _WRITERS or name in ("tee-object", "tee"):
                if (paths := self.puts(words[1:])) is None:
                    return other
                files += paths
                kind = "ends" if name in _WRITERS else kind
            elif name in _TELLS:
                only = self.messages(name, said, words, step)
                kind = "ends"
            elif name in ("%", "foreach", "foreach-object") and any(s and not _ITS_PART.fullmatch(s) for s in said[1:]):  # gi a.md | % CopyTo a.ps1
                return other
            elif name not in _SHOWS and not (name == "new-object" and len(words) > 1 and _ENCODING.fullmatch(said[1])):
                return other
        self.files += files
        return (kind, only) if all(map(_is_page, files)) else other

    @staticmethod
    def messages(name: str, said: list[str], words, step) -> list[tuple[int, int]]:
        """Where a message stands in the words of git and its like: behind -m, in --body=..., or in all that comes down the pipe for -F -."""
        out = []
        for n, w in enumerate(words[1:], 1):
            before = said[n - 1]
            if before in _MESSAGE or name in ("gh", "glab") and before in ("-t", "-b", "-n") or name == "git" and re.fullmatch(r"-[a-z]{1,4}m", before):
                out.append(w.at)
            elif w.parts and w.parts[0][0] == "is" and (m := re.match(r"(--[a-z]+)=", w.parts[0][1])) and m.group(1) in _MESSAGE:
                out.append(w.at)
            elif (m := _FROM_THE_PIPE.match(said[n])) and (said[n].endswith("-") or said[n + 1:n + 2] == ["-"]):
                out.append((step.begin, words[0].at[0]))
        return out

    # ---------------------------------------------------------------- where a text goes

    def read_back(self) -> bool:
        """Whether what stands in a file that is written here is read again and goes where nobody can tell: foo (gc README.md -Raw), [IO.File]::Copy('README.md', 'a.ps1')."""
        names = {path.replace("\\", "/").rsplit("/", 1)[-1].lower() for path in self.files}
        at: list[int] = []
        todo: list[tuple[int, bool]] = []  # where the name of a file stands, or (True) the file itself
        for step in self.steps:
            for part in step.line or ():
                if part.words and self.reader.starts(part) and (cmd := self.reader.named(part)) in _READS_BACK | _LISTS | _FINDS:
                    said = [self.path_of([w]).replace("\\", "/").rsplit("/", 1)[-1].lower() for w in part.words[1:] if not w.sign]
                    if cmd in _LISTS or any(name in names or re.search(r"[$*?\[]", name) for name in said) or step.line[0] is not part:
                        at += [part.words[0].at[0]] if cmd in _READS_BACK else []
                        todo += [(part.words[0].at[0], True)] if cmd not in _READS_BACK else []
        if any((to := self.ends(x)) is None or to & self.bad for x in at):
            return True
        todo += [(begin, False) for begin, end in self.reader.literals if end - begin < 400 and any(name in self.text[begin:end].lower() for name in names)]
        seen: set[tuple[str, bool]] = set()
        while todo:  # and what holds it: [IO.File]::Copy($f, 'a.ps1'), gci *.md | % { cp $_ a.ps1 }
            x, itself = todo.pop()
            if not itself and self.is_word(x):
                continue  # of a command: those are looked at by _Uses
            if (to := self.ends(x)) is None or itself and to & self.bad:
                return True
            for name in to:
                if (name, itself) not in seen:
                    seen.add((name, itself))
                    todo += [(where, itself) for where, key in self.reader.mentions if ("_" if key == "psitem" else key) == name]
        return False

    def is_word(self, at: int) -> bool:
        """Whether a place lies in the words of a command, and not in something that is worked out."""
        n = self.around(at)
        return n >= 0 and any(part.words and part.words[0].at[0] <= at < part.words[-1].at[1] and self.reader.starts(part) for part in self.steps[n].line or ())

    def around(self, at: int) -> int:
        """The innermost step that holds a place."""
        n = bisect_right(self.begins, at) - 1
        while n >= 0 and self.steps[n].end <= at:
            n = self.over[n]
        return n

    def ends(self, at: int) -> set[str] | None:
        """The names under which what stands at a place goes on, none when it ends in a page, a message or on the screen. None when nobody can tell."""
        from .psread import _key

        piped, n = False, self.around(at)
        while n >= 0:
            kind, only = self.told[n]
            if self.mixed[n] or only is not None and not any(a <= at < b for a, b in only):
                return None
            piped |= self.each and len(self.steps[n].line or ()) > 1  # 'a', 'b' | % { $x = $_ }
            if self.steps[n].names:
                return set(map(_key, self.steps[n].names)) | ({"_"} if piped else set()) if self.steps[n].names != ["?"] else None
            if kind == "ends":
                return {"_"} if piped else set()
            n = self.over[n]
        return ({"_"} if piped else set()) if self.shown else None


def _is_page(path: str) -> bool:
    return bool(_DOCUMENT.search(path.replace("\\", "/"))) or _waits(path, "")


class _Theirs:
    """A command as PowerShell reads it. it: None when PowerShell cannot read it, and so runs nothing of it."""

    def __init__(self, text: str) -> None:
        from .psread import _NotPowerShell, _Reader, _TooDeep

        self.raw = [i for i, c in enumerate(text) if c != "\r" or text[i + 1:i + 2] != "\n"] if "\r\n" in text else None  # its places in the text as it was given
        self.text = text.replace("\r\n", "\n").replace("\r", "\n")
        self.it: _Reader | None = _Reader(self.text)
        try:
            self.it.statements("", 0)
        except _NotPowerShell:
            self.it = None
        except (_TooDeep, RecursionError):
            self.it.unknown, self.it.literals = True, []

    def told(self, cwd: str, shown: bool) -> tuple[list[tuple[int, int]], dict[str, str], list[str]]:
        """Where the texts stand that are only written down, what goes into which file, and all files that are written."""
        from .psread import _DOUBLE

        text, reader = self.text, self.it
        if reader is None or reader.unknown or _LOOKS_AT_ITSELF.search(text):  # unknown: something is run of which nobody knows what it says
            return [], {}, []
        flow = _Flow(text, reader, shown)
        spans = []
        for begin, end in reader.literals:
            here = text[begin] == "@"
            a, b = (text.index("\n", begin) + 1, end - 3) if here else (begin + 1, end - 1)
            if a >= b or not re.search(r"\s", text[a:b]) or text[begin + here] in _DOUBLE and "$(" in text[a:b]:
                continue
            to = flow.ends(begin)
            if to is not None and not to & flow.bad:
                spans.append((a, b))
        if not spans:
            return [], {}, []
        if flow.files and self.may_run(flow.files, flow, cwd):
            return [], {}, []
        wrote: dict[str, str] = {}
        for line in self.lines():
            for t in touched(script_of(line, cwd)):
                if t.how in ("write", "append") and t.text:
                    _keep(wrote, t.path, t.text)
        if sum(_steers(path, cwd) for path in set(flow.files)) > sum(_steers(path, cwd) for path in wrote):  # what an agent will read must be known to whoever judges it
            return [], {}, []
        return [(self.raw[a], self.raw[b - 1] + 1) for a, b in spans] if self.raw else spans, wrote, flow.files

    def lines(self) -> list[str]:
        """What PowerShell does, in the words of a Unix shell."""
        from .psread import as_shell

        return list(dict.fromkeys((*self.it.out, *as_shell(self.text))))

    def may_run(self, files: list[str], flow: _Flow, cwd: str) -> set[str]:
        """Those of the files written by a command that it may run as well, by their name or by reading them back."""
        if flow.read_back():
            return set(files)
        lines = [line for line in self.lines() if line[:6] != "cp $_ "]  # $file.CopyTo('b'): read_back() knows which file that is
        uses = _Uses(script_of(_HERE.sub("./", _ITS_NAME.sub(r"$\1", "\n".join(lines))), cwd), _KEEPS | _SHOWS)
        return {path for path in files if uses.may_run(_HERE.sub("./", path), [])}

    def holds(self, a: int, b: int) -> bool:
        """Whether PowerShell too sees only a text in this place, one that nothing in it ends and that nothing is filled in to."""
        if self.it is None:
            return True
        at = a
        for x, y in sorted((self.raw[x], self.raw[y - 1] + 1) if self.raw else (x, y) for x, y in self.it.literals):
            if x <= at < y and (at > a or x < a):
                at = y
        return at > b - 1 and "$" not in self.text[a if not self.raw else 0:b if not self.raw else None]


def _around(script: Script) -> dict[int, tuple]:
    """The pipelines around each command, the next one first, with the place of what holds the command in them."""
    out: dict[int, tuple] = {}
    todo = [(line, ()) for line in [*script.pipelines, *(part for body in script.functions.values() for part in body)]]
    while todo:
        line, outer = todo.pop()
        for k, cmd in enumerate(line):
            out[id(cmd)] = outer
            todo += [(inner, ((line, k), *outer)) for inner in cmd.group or ()]
    return out


def _goes(cmd: Command, line: list[Command], k: int, around: dict[int, tuple], script: Script, shown: bool, reads: bool) -> list[tuple[str, Command]] | None:
    """The files into which the text goes that a command prints (reads: that it is given), none when it is only shown or sent. None when
    anything else may be done with it. shown: what the whole line prints goes to the screen."""
    out: list[tuple[str, Command]] = []
    on = True  # the text is still on its way out
    for part, n in ((line, k), *around.get(id(cmd), ())):
        for c in part[n:] if on else part[n:n + 1]:
            if c.program in script.functions or "xargs" in c.wrapped:
                return None
            if c is not part[n] or reads and c is cmd:
                words = [x.text for x in c.args]
                if c.group is not None or c.program not in _READS_IN and not (c is cmd and not c.words) or c.program == "sed" and not _SED_LOOKS.fullmatch(next((x for x in words if x[:1] != "-"), "")) or c.program == "rg" and any(x.startswith("--pre") for x in words) \
                        or c.program == "sort" and any(re.match(r"-\w*[oT]|--[oct]", x) for x in words) or c.program == "uniq" and len([x for x in words if x[:1] != "-"]) > (c is cmd) or c.program in _TELLS and not any(_FROM_THE_PIPE.match(x) and (x[-1:] == "-" or words[m + 1:m + 2] == ["-"]) for m, x in enumerate(words)):
                    return None
                out += [(x, c) for x in words if x[:1] != "-"] if c.program == "tee" else []
            out += [(x.text, c) for op, x in c.redirs if op in _WRITES and x.text != "/dev/null"]
        last = part[-1]
        on = on and last.program not in _TELLS and all(op not in _WRITES or any(x is e for e in last.errors) for op, x in last.redirs)
    return out if shown or not on else None


def _sent(prog: str, before: str, w: Word) -> bool:
    """git commit -m '...', gh pr create --body '...': a text that is only passed on. before: the word in front of it."""
    return prog in _TELLS and bool(before in _MESSAGE or prog in ("gh", "glab") and before in ("-t", "-b", "-n") or prog == "git" and re.fullmatch(r"-[a-z]{0,4}m", before)
                                   or re.match(r"--[a-z]+(?==)", w.text) and w.text.split("=")[0] in _MESSAGE)


def _told_here(text: str, script: Script, around: dict[int, tuple], a: int, b: int) -> bool:
    """Whether a Unix shell too sees only a quoted text in this place, and does nothing with it: for what PowerShell only writes down."""
    if (found := script.at(a)) is None:
        return False
    cmd, line, k = found
    w = next((w for w in (*cmd.words, *cmd.sets) if w.start <= a < w.end), None)
    if w is None or w.end < b or w.inner or (where := places(text, w)) is None:
        return False
    at, marks = where
    first, last = bisect_right(at, a - 1), bisect_right(at, b - 1)
    if last - first != b - a or " " in marks[first:last]:
        return False
    set_there = len(cmd.words) > 1 and cmd.words[0].text[:1] == "$" and cmd.words[1].text in ("=", "+=")  # $x = '...'
    if not cmd.words or not (w is cmd.words[0] or set_there or cmd.program in _SAID_THERE):
        return False
    if cmd.program in _TELLS and w is not cmd.words[0] and not _sent(cmd.program, next((x.text for x, y in zip(cmd.words, cmd.words[1:], strict=False) if y is w), ""), w):
        return False  # git clone 'ext::sh -c id'
    behind = [*line[k + 1:], *(c for outer, n in around.get(id(cmd), ()) for c in outer[n + 1:])]
    return not any(c.group is not None or "xargs" in c.wrapped or c.program not in _SAID_THERE for c in behind) and not any(c.program in script.functions for c in (cmd, *behind))


def _keep(wrote: dict[str, str], path: str, text: str) -> None:
    wrote[path] = f"{wrote[path]}\n{text}" if path in wrote else text


# ------------------------------------------------------------------------------------------ a text under a name, in a Unix shell

_TAKES_NAMES = frozenset("read printf unset test [ [[ getopts wait mapfile readarray export declare typeset local readonly let".split())  # programs of the shell that go by a name without a $
_MAY_REACH_IT = frozenset("eval source . exec trap alias hash enable let fc history env printenv compgen coproc mapfile readarray complete bind iex invoke-expression".split())
_IN_PASSING = lazy(r"\$\{!|\$_\b|\$\{_\W|@P\}|\(\(|\$\[|\b(?:BASH_ENV|BASH_COMMAND|PROMPT_COMMAND|allexport|PS[0-4])\b")  # ways to run what a name holds, or to get at it, without saying the name
_READS_IN = frozenset("cat head tail wc grep egrep fgrep rg md5sum sha256sum shasum cut nl sed tr sort uniq fold fmt pbcopy clip xclip less more cmp diff git gh glab tee".split())
_PLAIN_USE = lazy(r"\\.|\$\w+|\$\{#?\w+\}", re.S)
_IS_GIVEN = ("=",)  # the place where a name gets its value
_BARE_VALUE = lazy(r"(?:[^\s'\"`$()\\;&|<>]|\$(?=\w)|\$\{\w+\})*")


class _Names:
    """X='...'; echo "$X" > README.md, BODY=$(cat <<'E' ... E); gh pr create --body "$BODY": texts that are only written down, shown or sent, whatever name they have on the way."""

    def __init__(self, text: str, script: Script, pages: list[tuple[int, int]], shown: bool) -> None:
        self.text, self.script, self.pages, self.shown = text, script, pages, shown
        self.held: dict[str, list[tuple[int, int]]] = {}  # where the texts of a name stand
        self.around = _around(script)
        self.files: dict[str, list[tuple[str, Command]]] = {}
        self.fine: set[str] = set()
        for cmd, _, _ in script.top:
            for w in cmd.sets:
                if (m := _ASSIGN.match(w.text)) and (at := self.value(w, m.end())):
                    self.held.setdefault(re.split(r"[+=\[]", w.text, maxsplit=1)[0], []).append(at)
            if cmd.program == "read" and cmd.here_at and cmd.here_at[2] and (names := [a.text for a in cmd.args if re.fullmatch(r"[A-Za-z_]\w*", a.text)]):
                self.held.setdefault(names[-1], []).append(cmd.here_at[:2])
        if not self.held or len(self.held) > 40 or script.unread or not any(re.search(r"\s", text[a:b]) for spans in self.held.values() for a, b in spans) or not all(map(self.harmless, (c for c, _, _ in script.each))):
            return
        goes: dict[str, set[str]] = {}
        for name in self.held:
            to = [x for m in re.finditer(rf"(?<!\w){name}(?!\w)", text) if (x := self.use(m.start(), m.end())) != _IS_GIVEN]
            if to and None not in to:
                goes[name] = set().union(*to)
        fine = set(goes)
        while (left := {name for name in fine if goes[name] <= fine}) != fine:
            fine = left
        rest, last = [], 0
        for a, b in sorted([*pages, *(at for name in fine for at in self.held[name])]):
            if a >= last:
                rest, last = [*rest, text[last:a]], b
        self.fine = fine if not _IN_PASSING.search("".join([*rest, text[last:]])) else set()

    def value(self, w: Word, skip: int) -> tuple[int, int] | None:
        """Where a value stands that is given as it is: '...', "..." without a command in it, or $(cat <<'E' ... E)."""
        begin, end = w.start + skip, w.end
        said = self.text[begin:end]
        if len(said) > 1 and said[0] == said[-1] == "'" and "'" not in said[1:-1]:
            return begin + 1, end - 1
        if quoted := len(said) > 1 and said[0] == said[-1] == '"':
            begin, end, said = begin + 1, end - 1, said[1:-1]
            if not re.search(r'(?<!\\)(?:\\\\)*(?:"|`|\$\()', said):
                return begin, end
        if said[:2] == "$(" and said[-1:] == ")" and (at := document_in(said[2:-1])):
            return begin + 2 + at[0], begin + 2 + at[1]
        return (begin, end) if not quoted and _BARE_VALUE.fullmatch(said) else None

    @staticmethod
    def harmless(cmd: Command) -> bool:
        """Whether a command says itself what it runs, and does not take whatever names there are."""
        prog, args = cmd.program, [w.text for w in cmd.args]
        if prog in _MAY_REACH_IT or re.search(r"[$`*?]", prog):
            return False
        if prog in ("export", "declare", "typeset", "local", "readonly"):
            return bool(args) and all(re.match(r"[A-Za-z_]\w*(?:=|$)", a) for a in args)
        return prog != "set" or bool(args) and all(re.fullmatch(r"[-+][efhmnuvxBCEHTo]+|pipefail|errexit|nounset|xtrace|--", a) for a in args)

    def use(self, a: int, b: int) -> tuple[str, ...] | None:
        """Where a name is said: the names that get what it holds, none when that ends there. None when nobody can tell."""
        text = self.text
        if any(x <= a < y for x, y in self.pages):
            return ()
        for name, spans in self.held.items():
            if any(x <= a < y for x, y in spans):
                return (name,)
        found = self.script.at(a)
        if found is None:  # in a comment
            line = text[text.rfind("\n", 0, a) + 1:a]
            return () if line.lstrip()[:1] == "#" and not self.script.functions else None
        cmd, line, k = found
        w = next(w for w in Script.words_of(cmd) if w.start <= a < w.end)
        if a == w.start and any(w is x for x in cmd.sets) or cmd.program == "read" and cmd.here_at:
            return _IS_GIVEN
        said = _PLAIN_USE.sub("", text[w.start:w.end])
        if "$" in said or "`" in said or len(cmd.words) > 1 and cmd.words[1].text == "in":
            return None
        if text[a - 1:a] != "$" and text[max(0, a - 2):a] != "${" and text[max(0, a - 3):a] != "${#":  # --body
            return None if cmd.program in _TAKES_NAMES else ()
        if any(w is x for x in cmd.sets):
            return (re.split(r"[+=\[]", w.text, maxsplit=1)[0],) if not cmd.words else None
        files = self.told(cmd, line, k, w)
        if files is None:
            return None
        for name in re.findall(r"\w+", text[a:b]):
            self.files.setdefault(name, []).extend(files)
        return ()

    def told(self, cmd: Command, line: list[Command], k: int, w: Word) -> list[tuple[str, Command]] | None:
        """The files into which a command puts what stands in one of its words, none when it shows or sends it. None when it may do something else with it."""
        prog, args = cmd.program, cmd.args
        if any(c.program in self.script.functions for c in line):
            return None
        if prog in ("[", "[[", "test"):
            return [] if len(args) - (prog != "test") == 2 and args[0].text in ("-n", "-z") else None
        reads = any(op == "<<<" and x is w for op, x in cmd.redirs)
        if not reads and not (prog in _PRINTS and not (args and args[0].text.startswith("-v"))):
            n = next((n for n, x in enumerate(args) if x is w), 0)
            before = args[n - 1].text if n else ""
            return [] if _sent(prog, before, w) else None
        return _goes(cmd, line, k, self.around, self.script, self.shown, reads)

    def spans(self, uses) -> tuple[list[tuple[int, int]], list[str]]:
        """Where the texts stand, and the files they go to."""
        into = [(uses().fixed(path), cmd) for name in self.fine for path, cmd in self.files.get(name, ())]
        if not self.fine or any(_steers(path, cmd.cwd) or not (_DOCUMENT.search(path) or _waits(path, cmd.cwd)) or uses().may_run(path, [cmd]) for path, cmd in into):
            return [], []
        return [at for name in self.fine for at in self.held[name] if at[0] < at[1]], [path for path, _ in into]


# ------------------------------------------------------------------------------------------ Unix shells, and a line handed to another shell

def handed_text(cmd: Command) -> tuple[Word, str] | None:
    """bash -lc '...' and powershell -NoProfile -Command '...': the word that is the script, and what reads it."""
    prog = cmd.program
    if cmd.group is not None or not (prog in _POWERSHELL or _A_SHELL.fullmatch(prog)) or len(cmd.args) < 2:
        return None
    for n, w in enumerate(cmd.args[:-1]):
        if w.quoted or w.text[:1] not in "-+":
            if n and prog in _POWERSHELL and re.match(r"-(?:ex|ep|w|v|inp|o|conf|cus|s)", cmd.args[n - 1].text, re.I) or n and re.fullmatch(r"[-+][a-zA-Z]*[oO]|--(?:rc|init-)file", cmd.args[n - 1].text):
                continue
            return None
        if re.match(r"-c(?:o\w*)?$", w.text, re.I) if prog in _POWERSHELL else re.fullmatch(r"-[a-zA-Z]{0,8}c", w.text):
            script = cmd.args[n + 1]
            return (script, "powershell" if prog in _POWERSHELL else "bash") if not script.inner and script.quoted and (prog not in _POWERSHELL or n + 2 == len(cmd.args)) else None
    return None


def places(text: str, w: Word) -> tuple[list[int], str] | None:
    """Where each letter of a word stands in the command, and between which marks. None for a word that is written in a way not read here."""
    at, marks, said, i, mark = [], [], [], w.start, " "
    while i < min(w.end, len(text)):
        c = text[i]
        if mark == " " and c in "'\"":
            mark = c
        elif c == mark:
            mark = " "
        else:
            if c == "\\" and (mark == " " or mark == '"' and text[i + 1:i + 2] in ("$", "`", '"', "\\", "\n")):
                i += 1
                if text[i:i + 1] == "\n":
                    i += 1
                    continue
            elif mark == " " and c == "$" and text[i + 1:i + 2] in ("'", '"'):
                return None
            at.append(i)
            marks.append(mark)
            said.append(text[i:i + 1])
        i += 1
    return (at, "".join(marks)) if "".join(said) == w.text else None


def _in_quotes(text: str, w: Word) -> tuple[int, int] | None:
    """Where the text stands of a word that is quoted as a whole, with nothing in it that the shell runs: 'a b' and "a b"."""
    a, b = w.start + 1, w.end - 1
    mark = text[w.start:a]
    if w.inner or b <= a or mark not in ("'", '"') or text[b:w.end] != mark:
        return None
    return None if mark in (text[a:b] if mark == "'" else re.sub(r"\\.", "", text[a:b], flags=re.S)) else (a, b)


def _spans(text: str, shell: str, cwd: str, depth: int) -> tuple[list[tuple[int, int]], dict[str, str], list[str]]:
    """Where the texts stand that are only written down, what goes into which file, and all files that are written."""
    out: list[tuple[int, int]] = []
    wrote: dict[str, str] = {}
    files: list[str] = []
    theirs: _Theirs | None = None
    if shell != "bash":  # whoever reads it, a text is one only when both see it so
        from .psread import may_be

        if shell == "powershell" or may_be(text):
            theirs = _Theirs(text)
            if shell == "powershell" and theirs.it is None:
                return out, wrote, files
            if _HAS_A_TEXT.search(text):
                out, wrote, files = theirs.told(cwd, not depth)
                if out and shell != "powershell":
                    around = _around(script_of(text, cwd))
                    if not all(_told_here(text, script_of(text, cwd), around, a, b) for a, b in out):
                        out, wrote, files = [], {}, []
    if "<<" not in text and not re.search(r"-\w{0,12}c|\w\+?=(?:[\"']|\$\()", text, re.I) and not ((">" in text or "tee" in text) and re.search(r"\b(?:echo|printf)\b", text)):
        return out, wrote, files
    script = script_of(text, cwd)
    mine: list[tuple[int, int]] = []
    kept: list[_Uses] = []

    def uses() -> _Uses:
        if not kept:
            kept.append(_Uses(script))
        return kept[0]

    def pages(cmd: Command, line: list[Command], k: int, reads: bool) -> list[tuple[str, Command]]:
        """The pages into which a command puts its text, when that is all that becomes of it."""
        told = _goes(cmd, line, k, uses().around, script, not depth and id(cmd) not in uses().inside, reads)
        told = [(uses().fixed(path), c) for path, c in told or ()]
        return told if all(_DOCUMENT.search(path) or _waits(path, c.cwd) for path, c in told) and not any(uses().may_run(path, [cmd, *(c for _, c in told)]) for path, _ in told) else []

    for cmd, line, k in [*script.top, *(item for body in script.functions.values() for pipeline in body for item in _flat(pipeline))]:  # those whose places are places in this text
        if cmd.here_at and cmd.program in ("cat", "tee", "sponge", "") and cmd.program not in script.functions:
            begin, end, literal = cmd.here_at
            if not literal and re.search(r"\$\(|`", text[begin:end]) or not (into := pages(cmd, line, k, True)):
                continue
            mine.append((begin, end))
            for path, c in into:
                _keep(wrote, tidy(path, c.cwd), text[begin:end])
            files += [path for path, _ in into]
        elif said := [w for op, w in cmd.redirs if op == "<<<"] if cmd.program in ("cat", "tee", "sponge") else [w for w in cmd.args if w.quoted] if cmd.program in ("echo", "printf") and not (cmd.args and cmd.args[0].text[:2] == "-v") else []:
            spans = [at for w in said if re.search(r"\s", w.text) and (at := _in_quotes(text, w))]
            if not spans or not (into := pages(cmd, line, k, cmd.program not in ("echo", "printf"))) or not all(_DOCUMENT.search(path) for path, _ in into):
                continue
            mine += spans
            for path, c in into:
                _keep(wrote, tidy(path, c.cwd), "\n".join(w.text for w in said))
            files += [path for path, _ in into]
        elif depth < 4 and (handed := handed_text(cmd)):
            w, reads = handed
            inner, had, to = _spans(w.text, reads, cmd.cwd, depth + 1)
            if not inner or (where := places(text, w)) is None or any(uses().may_run(path, [cmd]) for path in to):
                continue
            at, marks = where
            here = [(at[a], at[b - 1] + 1) for a, b in inner if marks[a] == marks[b - 1] != " " and not any(
                marks[i] == '"' and w.text[i] == "$" and (text[at[i] - 1] != "\\" or at[i - 1] == at[i] - 1) for i in range(a, b))]  # "...$X...": what is filled in there may end the text early
            mine += here
            for path, said in had.items() if here else ():
                _keep(wrote, path, said)
            files += to
    if "$" in text and "=" in text or "read" in text:
        told, to = _Names(text, script, mine, not depth).spans(uses)
        mine += told
        files += to
    if theirs is not None and mine:
        mine = [at for at in mine if theirs.holds(*at)] if not _LOOKS_AT_ITSELF.search(text) else []
    return [*out, *mine], wrote, files


def not_run(text: str, cwd: str, files: list[str]) -> set[str]:
    """Those of the files written by a PowerShell command that it does not run, as PowerShell itself reads it. None of them where nobody can tell."""
    theirs = _Theirs(one_spelling(text))
    if theirs.it is None or theirs.it.unknown or _LOOKS_AT_ITSELF.search(theirs.text):
        return set()
    return set(files) - theirs.may_run(files, _Flow(theirs.text, theirs.it, True), cwd)


@once
def written_down(text: str, shell: str = "", cwd: str = "") -> tuple[str, dict[str, str]]:
    """The command with what it only writes down blanked out, and the texts it puts into files, by their paths."""
    spans, wrote, _ = _spans(one_spelling(text), shell, cwd, 0) if "<<" in text or "'" in text or '"' in text or shell == "powershell" else ([], {}, [])
    if spans and not shell and "^" in text and not all(any(a <= m.start() < b for a, b in spans) for m in _CARET_ENDS.finditer(text)):
        return text, {}  # lines that end in a caret are cmd's, which has other ideas of what a text is
    out, done = [], 0
    for begin, end in sorted(spans):
        if begin >= done:
            out += [text[done:begin], re.sub(r"[^\n]", "_", text[begin:end])]
            done = end
    return "".join([*out, text[done:]]), wrote
