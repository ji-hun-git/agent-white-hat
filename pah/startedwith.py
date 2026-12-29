"""Commands that a program starts, in every language but the shells: found where they are started, spelled as one
command line and judged like a command somebody types. Whether it is written as one string or word by word makes no difference:

    execSync("ssh -R 9000:localhost:22 x@host")            system("ssh", "-R", "9000:localhost:22", "x@host")
    spawn("ssh", ["-R", "9000:localhost:22", "x@host"])    Command::new("ssh").args(["-R", ...])    ["ssh", "-R", ...].execute()

Values that are only known at run time become variables ($name), so nothing is made up about them. Nothing is run."""
from __future__ import annotations

import re

from .codectx import has
from .lazyre import lazy

MOST_COMMANDS = 300  # in one file
MOST_WORDS = 80
MOST_CHARS = 8_000

# What starts a program, up to where its words begin. Names that also mean something else (run, start, call) count only with the owner that makes them this.
_HEAD = lazy(
    r"(?<![\w$])(?:(?:child_process|childProcess|cp|proc|child|process|Bun|execa|shell|shelljs|sh|IO|Kernel|Open3|PTY|Process|os|io|vim|vim\.fn|fn|osproc|std|System|Sys|Erlang)\s?(?:\.|::)\s?)?"
    r"(?P<name>execFileSync|execFile|execSync|execAsync|execaCommandSync|execaCommand|execaSync|execa|spawnSync|spawn|exec|shell_exec|shellExec|passthru|system2|systemlist|system|popen2e|popen3|popen|proc_open|pcntl_exec|capture2e|capture2|capture3|"
    r"execvpe|execvp|execve|execv|execlp|execl|posix_spawnp?|execCmdEx|execCmd|execProcess|execShellCmd|staticExec|gorge|jobstart|job_start|termopen|callProcess|callCommand|readProcess|shell-command-to-string|call-process|start-process|shell-command|ShellExecuteW?|WinExec)"
    r"(?P<open>\s{0,3}\(\s{0,40}|[^\S\n]{1,3}(?=[\"'`]))"
    r"|\b(?P<owned>Bun\s?\.\s?spawn(?:Sync)?|Deno\s?\.\s?(?:Command|run)|Process\s?\.\s?(?:run|runSync|start|Start|new)|exec\s?\.\s?Command(?:Context)?|Command::new|ProcessStartInfo|ProcessBuilder|commandLine|System\s?\.\s?(?:cmd!?|shell)|"
    r"subprocess\s?\.\s?(?:run|call|Popen|check_call|check_output|getoutput|getstatusoutput)|os\s?\.\s?(?:system|popen)|asyncio\s?\.\s?create_subprocess_(?:exec|shell)|(?:check_call|check_output|Popen)|"
    r"vim\s?\.\s?system|os\s?\.\s?execute|os:cmd|Sys\s?\.\s?command|Child\s?\.\s?(?:run|init)|new\s{1,3}Process|sh|bat|run)(?P<open2>\s{0,3}\(\s{0,40}|[^\S\n]{1,3}(?=[\"'`]))")
# ["curl", "-d", t].execute() in Groovy, Seq("curl", "-d", t).! in Scala, "curl -d x".execute(), "curl".!!
_TAIL = lazy(r"[\])\"']\s?\.\s?(?:execute\s?\(|!{1,2}(?![\w=])|lineStream\b|lazyLines\b|run\s?\(\s?\))")
_BACKTICKS = lazy(r"(?<![\w$)\]`\\])`([^`\n]{1,2000})`|(?<![\w$@%])(?:%x|qx)\s?(?:\(([^\n]{1,2000}?)\)|\{([^\n]{1,2000}?)\}(?!\})|\[([^\]\n]{1,2000})\]|\|([^|\n]{1,2000})\||/([^/\n]{1,2000})/|!([^!\n]{1,2000})!)")
_TAGGED = lazy(r"(?:(?<=await )|(?<=return )|(?<=[(=,\[!>;\n])|(?<=[(=,\[!>;] )|(?<=Bun\.))\$(?:\.sync|\(\s?\{[^{}`]{0,200}\}\s?\))?`((?:[^`\\]|\\[\s\S]){1,4000})`")  # await $`rm -rf dist`: zx, execa and the shell of Bun
_SAID = r"(?<![\w$.])(NAMES)\s{0,9}(?::\s{0,3}\w{1,20}\s{0,9})?(?::=|=(?![=>]))\s{0,9}(?=[a-zA-Z@$]{0,2}[\"'`])"
_ITS_EXEC = lazy(r"(?:getRuntime\(\)|child_process['\"`]\s?\)|\b(?:runtime|rt|r))\s?\.\s?$", re.I)
_NAME = lazy(r"[A-Za-z_$@][\w$]{0,80}(?:\s?(?:\.|->|::|\?\.)\s?[\w$]{1,80}){0,6}[!?]?")
_LABEL = lazy(r"(?:\w{1,30}\s?(?:=|:)(?![=:])\s?|\.\w{1,20}\s?=\s?)(?=[&\[({\"'`.]|new\b)")  # args: [...], argv = &.{...}
_KEYWORD = lazy(r"\w{1,30}\s?(?:=(?!=)|:(?!:))\s?")
_WRAPS = lazy(r"(?:new\s{1,4}String\s?\[\s?\]|new\s?\[\s?\]|(?:List|Set)\.of|(?:java\.util\.)?Arrays\.asList|listOf|arrayOf|Seq|Array|List|c|vec!|array|\[\s?\]string|\[\]const\s\w+|&|@|\.(?=\{))\s?(?=[(\[{&.])")
_HOME = lazy(r"(?i)\b(?:homedir|home_dir|user\.home|userprofile|Dir\.home|expanduser|UserHomeDir|HOME)\b")
_CHAIN = lazy(r"\s{0,40}(?:\?|\.unwrap\(\))?\s{0,40}\.\s{0,4}(?P<what>\w{1,30})\s{0,3}\(")
_JOINS = lazy(r"\s{0,40}(?:\+|\.\.|<>|~|\.(?=\s?[$\"'(])|&(?!&)|\^)\s{0,40}")
_QUOTED = lazy(r"\"\"\"(?P<a>(?:(?!\"\"\")[\s\S]){0,4000})\"\"\"|'''(?P<b>(?:(?!''')[\s\S]){0,4000})'''|\[\[(?P<g>[^\]]{0,4000})\]\]|[a-zA-Z@$]{0,2}\"(?P<c>(?:[^\"\\\n]|\\[\s\S]){0,4000})\"|"
               r"[a-zA-Z@$]{0,2}'(?P<d>(?:[^'\\\n]|\\[\s\S]){0,4000})'|`(?P<e>(?:[^`\\]|\\[\s\S]){0,4000})`")
_HELD = lazy(r"#\{\s?([^{}\n]{0,80})\}|\$\{\s?([^{}\n]{0,80})\}|\\\(([^()\n]{0,80})\)")
_BRACED = lazy(r"(?<!\{)\{([^{}\n]{1,80})\}(?!\})")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": ""}
_TELLS = lazy(r"-\w{0,4}c|/[ck]|-Command", re.I)
_SHELL = lazy(r"(?:/\S{0,40}/)?(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh")
_TWO_TEXTS = ("ProcessStartInfo", "Start", "ShellExecute", "ShellExecuteW")  # Process.Start("program", "all its words in one text")
NOT_HERE = (".pyi", ".sh", ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".ipynb", ".md", ".html", ".vbs", ".sql", ".css")
_ANY = ("$`", "$({", "$.sync`", "proc_", "exec", "spawn", "system", "popen", "process", "command", "cmd", "passthru", "capture", "`", "qx", "%x", "seq(", "gorge", "jobstart", "termopen", ".run(", "sh(", "sh ", "bat")


def _unescaped(said: str) -> str:
    return re.sub(r"\\([\s\S])", lambda m: _ESCAPES.get(m.group(1), m.group(1)), said) if "\\" in said else said


def _variable(expression: str) -> str:
    """What a value is called when only the running program knows it. The home folder is one everybody knows."""
    if _HOME.search(expression):
        return "~"
    name = re.search(r"[A-Za-z_]\w{0,60}(?=\W{0,3}$)", expression)
    return "$" + (name.group() if name else "x")


def _literal(m: re.Match) -> str:
    said = next(g for g in m.groups() if g is not None)
    said = said if m.lastgroup in ("a", "b", "g") else _unescaped(said)
    if m.group()[0] in "fF$" or m.group()[:2].lower() in ("rf", "@$"):  # f"rm -rf {folder}", $"/c {line}"
        said = _BRACED.sub(lambda h: _variable(h.group(1)), said)
    return _HELD.sub(lambda h: _variable(next((g for g in h.groups() if g), "")), said)


def _word(text: str, at: int, end: int) -> tuple[str, int, bool] | None:
    """(the word, where it ends, whether any of it is written there) for one argument: literals, names and what joins them."""
    out, i, written = [], at, False
    for _ in range(12):
        m = _QUOTED.match(text, i, end)
        if m:
            out.append(_literal(m))
            written, i = True, m.end()
        else:
            m = _NAME.match(text, i, end)
            if not m:
                break
            i = m.end()
            while i < end and text[i] in "([":  # a call or an index: os.homedir(), env["HOME"]
                close = _closing(text, i, end)
                if close < 0:
                    return None
                i = close + 1
                more = re.compile(r"\s?(?:\.|->|\?\.)\s?\w{1,60}|!").match(text, i, end)
                i = more.end() if more else i
            out.append(_variable(text[m.start():min(i, m.start() + 200)]))
        joined = _JOINS.match(text, i, end)
        if not joined:
            break
        i = joined.end()
    return ("".join(out), i, written) if out else None


def _closing(text: str, opened: int, end: int) -> int:
    depth, i = 0, opened
    end = min(end, opened + 2000)
    while i < end:
        c = text[i]
        if c in "\"'`":
            m = _QUOTED.match(text, i, end)
            if m and m.end() > i:
                i = m.end()
                continue
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if not depth:
                return i
        i += 1
    return -1


def _words(text: str, at: int, options: bool, bare: bool, long_brackets: bool = False) -> tuple[list[tuple[str, bool]], int]:
    """The words of a call from its first argument on. options: a { ... } after the program holds words too (Deno). bare: no parenthesis was
    opened, so a line's end closes it."""
    words: list[tuple[str, bool]] = []
    depth, i, end, listed = 0, at, min(len(text), at + MOST_CHARS), False
    while i < end and len(words) < MOST_WORDS:
        c = text[i]
        if c == "\n" and bare and not depth and words and not text[:i].rstrip().endswith((",", "\\")):
            break
        if c in " \t\r\n,;&\\":
            if c == ";":
                break
            i += 1
            continue
        if c == "#" or text.startswith("//", i):  # a remark between two words
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        m = _WRAPS.match(text, i, end) or _LABEL.match(text, i, end)
        if m and m.end() > i:
            i = m.end()
            continue
        named = _KEYWORD.match(text, i, end) if c.isalpha() else None
        if named:  # shell=True, cwd=here, timeout: 5: not a word of the command
            i = named.end()
            while i < end and text[i] not in ",)]}\n;":
                close = _closing(text, i, end) if text[i] in "([{\"'`" else -1
                i = close + 1 if close > i else i + 1
            continue
        if c in "([{" and not (long_brackets and text.startswith("[[", i)):
            if c == "{" and words and not options:
                break
            depth, listed, i = depth + 1, listed or bool(words) or c == "[", i + 1
            continue
        if c in ")]}":
            depth -= 1
            i += 1
            if depth < 0 or listed and depth <= 0:
                break
            continue
        got = _word(text, i, end)
        if (got is None or got[1] <= i) and c in ".=:" and options:
            i += 1
            continue
        if got is None or got[1] <= i:
            break
        words.append((got[0], got[2]))
        i = got[1]
    return words, i


def _line(words: list[str], two_texts: bool) -> str:
    """The words as a line for a shell."""
    if len(words) == 1:
        return words[0]
    if two_texts:
        return " ".join(words[:2])
    line = " ".join(w if w and not re.search(r"[\s\"'|;&<>()`]", w) else "'" + w.replace("'", "'\\''") + "'" for w in words)
    told = next((i for i, w in enumerate(words[:-1]) if i and _TELLS.fullmatch(w)), 0) if _SHELL.fullmatch(words[0]) else 0
    if told:
        line += "\n" + words[told + 1]
    return line


def _held(text: str, words: list[tuple[str, bool]], at: int, known: dict[str, list[tuple[int, str]]]) -> list[tuple[str, bool]]:
    """The words with what a name among them was given as one text before: c = "rm -rf ~"; execSync(c). known: what was looked up so far."""
    out = []
    for w, written in words:
        if not written and re.fullmatch(r"\$[A-Za-z_]\w{0,60}", w) and (w in known or len(known) < 60):
            if w not in known:
                known[w] = []
                for m in re.finditer(_SAID.replace("NAMES", w[1:]), text):
                    said = _QUOTED.match(text, m.end())
                    if said and re.match(r"\s{0,9}(?:[;,)}\n]|$)", text[said.end():said.end() + 12]):
                        known[w].append((m.start(), _literal(said)))
            if known[w]:
                w, written = next((said for begin, said in reversed(known[w]) if begin < at), known[w][0][1]), True
        out.append((w, written))
    return out


def commands(text: str, path: str):
    """(position, command line) of the programs that code starts. Only those of which something is written there."""
    low = path.lower()
    if low.endswith(NOT_HERE) or len(text) > 3_000_000 or not has(text.lower(), _ANY):
        return
    found, last, empty, known = 0, -1, 0, {}
    ticks = low.endswith((".rb", ".pl", ".pm", ".php", ".cr", ".rake", ".gemspec", ".podspec")) or low.rsplit("/", 1)[-1] in ("gemfile", "rakefile", "podfile", "fastfile")
    for m in _HEAD.finditer(text):
        if m.start() < last:
            continue
        name = m.group("name") or re.sub(r"\s", "", m.group("owned"))
        if m.group("name") and name == "exec" and text[max(0, m.start() - 1):m.start()] in (".", "/", ")", "]") and not _ITS_EXEC.search(text, max(0, m.start() - 60), m.start()):
            continue  # a regular expression's exec(), a database's exec()
        opened = m.group("open") or m.group("open2")
        if name in ("sh", "bat", "run") and "(" in opened and not low.endswith((".groovy", ".jl", ".gradle", ".nim", ".cr", ".rb")) and low.rsplit("/", 1)[-1] != "jenkinsfile":
            continue
        words, end = _words(text, m.end(), "Deno" in name or "Child" in name, "(" not in opened, low.endswith((".lua", ".luau")))
        if name == "Command::new":
            for _ in range(60):
                more = _CHAIN.match(text, end)
                if not more:
                    break
                close = _closing(text, more.end() - 1, len(text))
                if close < 0:
                    break
                if more.group("what") in ("arg", "args"):
                    words += _words(text, more.end(), False, False)[0]
                end = close + 1
        elif name.startswith("exec.CommandContext") and words and not words[0][1]:
            words = words[1:]
        elif "Child" in name:
            words = words[next((i for i, w in enumerate(words) if w[1]), 0):]
        elif name in ("execl", "execlp", "execv", "execvp", "execve", "execvpe") and len(words) > 2:
            words = words[:1] + words[2:]  # the second word is the program's own name
        elif name in ("call-process", "start-process"):
            words = [w for w in words if w[0] not in ("$nil", "$t")]
        if any(not written for _, written in words):
            words = _held(text, words, m.start(), known)
        if not any(written for _, written in words):
            empty += 1
            if empty > 3000:
                return
            continue
        last = m.end()
        yield m.start(), _line([w for w, _ in words], name.split(".")[-1] in _TWO_TEXTS)[:MOST_CHARS]
        found += 1
        if found >= MOST_COMMANDS:
            return
    for m, _ in zip(_TAIL.finditer(text), range(MOST_COMMANDS), strict=False) if ".execute" in text or ".!" in text or "Stream" in text else ():
        begin = _opening(text, m.start())
        if begin is None:
            continue
        words, _ = _words(text, begin, False, False)
        if any(written for _, written in words):
            yield begin, _line([w for w, _ in words], False)[:MOST_CHARS]
    for m, _ in zip(_TAGGED.finditer(text), range(MOST_COMMANDS), strict=False) if "$`" in text or "$({" in text or "$.sync`" in text else ():
        yield m.start(), _literal(_QUOTED.match(text, m.start(1) - 1))[:MOST_CHARS]
    for m, _ in zip(_BACKTICKS.finditer(text), range(MOST_COMMANDS), strict=False) if ticks else ():
        yield m.start(), _HELD.sub(lambda h: _variable(next((g for g in h.groups() if g), "")), next(g for g in m.groups() if g))


def _opening(text: str, closed: int) -> int | None:
    """Where the list or string that ends here begins."""
    c = text[closed]
    begins = max(0, closed - 4000)
    if c in "\"'":
        at = text.rfind(c, max(begins, text.rfind("\n", 0, closed) + 1), closed)
        return at if at >= 0 else None
    want, depth = {"]": "[", ")": "("}[c], 0
    for i in range(closed, begins - 1, -1):
        if text[i] == c:
            depth += 1
        elif text[i] == want:
            depth -= 1
            if not depth:
                return i
    return None
