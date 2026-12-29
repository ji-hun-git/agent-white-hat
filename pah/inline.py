"""Programs that stand in the command itself: python3 -c '...', node -e "...", python3 - <<'EOF', echo '...' | python3.

A file that is about to run is read as code. The same lines typed behind -c used to be read as text of a command only, so a path put
together from pieces, or quotes written with backslashes, went unseen. programs() hands them out as the interpreter gets them, also when
another program starts it (uv run python -c, npx tsx -e, Start-Process), and
settings_changed() says which settings of an agent such a program changes. A program that only reads them, or copies them out, is not
named."""
from __future__ import annotations

import re

from .lazyre import lazy

MOST = 20_000  # characters of one program
_LANGUAGES = {".py", ".js", ".rb", ".pl", ".php", ".lua"}  # what shells and cmd are handed is unfolded into commands already


def programs(texts: list[str], cwd: str) -> list[tuple[str, str]]:
    """(code, ending) of the programs that the command carries with it."""
    from .cmdread import _said, script_of
    from .effects import interpreter_of

    out: dict[tuple[str, str], None] = {}
    for text in texts[:24]:
        for cmd, line, k in script_of(text, cwd).each:
            words, row = interpreter_of(cmd) if cmd.words else ([], None)
            if row is None or row[1] not in _LANGUAGES or len(out) >= 8:
                continue
            _, ending, values, inline, _ = row
            code, file = _handed_over(words[1:], values, inline)
            if not code and not file:  # nothing named: the program comes in on standard input
                code = cmd.told() or (_said(line[k - 1], line, k - 1) if k and line[k - 1].group is None else "") or ""
            if code.strip():
                out[(_one_statement_a_line(code[:MOST]), ending)] = None
    return list(out)


def _handed_over(words: list[str], values: set, inline: set) -> tuple[str, str]:
    """(code, file) an interpreter's words name; the code may stand in the next word or in the same one."""
    code, i = [], 0
    while i < len(words):
        w = words[i]
        if w in inline or re.fullmatch(r"-[a-zA-Z]{1,6}", w) and "-" + w[-1] in inline:
            code += words[i + 1:i + 2]
            if "-c" in inline:
                break  # what follows are the program's own arguments
            i += 2
        elif w.startswith("--") and w.split("=", 1)[0] in inline:
            code.append(w.split("=", 1)[1])
            i += 1
        elif (stuck := re.match(r"-[a-zA-Z]{0,4}?([a-zA-Z])(?=[^\w=-]|\w+[\s(.;=])", w)) and "-" + stuck.group(1) in inline:
            code.append(w[stuck.end():])
            i += 1
        elif w in values:
            i += 2
        elif w.startswith("-") and len(w) > 1:
            i += 1
        else:
            return "\n".join(code), "" if code or w == "-" else w
    return "\n".join(code), ""


def _one_statement_a_line(code: str) -> str:
    """`a = 1; b = 2` over two lines, as a file would have it: the rules for code look at lines. What stands in brackets or quotes stays."""
    if ";" not in code:
        return code
    out, quote, depth = [], "", 0
    i = 0
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\":
                out.append(code[i:i + 2])
                i += 2
                continue
            if c == quote or c == "\n" and quote != "`":
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth = max(0, depth - 1)
        elif c == ";" and not depth:
            out.append("\n")
            i += 1
            while code[i:i + 1] in (" ", "\t"):
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


# --------------------------------------------------------------------------------------------------- what it does to settings

_AGENT = r"\.(?:claude|codex|gemini|cursor|copilot|kiro|cline|devin|openclaw|agents)"
_BETWEEN = r"[\"'`\s/\\,()+}]{1,12}"
# '~/.claude/settings.json', '.claude' / 'settings.json', '.claude', 'settings.json': from the first quote to the last
_PLACE = lazy(r"[\"'`][^\"'`\n]{0,200}?(?:" + _AGENT + _BETWEEN + r"(?:config" + _BETWEEN + r")?(?:settings(?:\.local)?\.json|hooks(?:\.v1)?\.json|config\.(?:toml|json)|(?:hooks|plugins)(?![\w.-]))|\.claude\.json\b|\.personal-anti-hack(?![\w.-]))"
              r"[^\"'`\n]{0,200}[\"'`]", re.I)
_FOLDER = lazy(r"[\"'`][^\"'`\n]{0,200}?" + _AGENT + r"[\\/]{0,2}[\"'`]", re.I)
_NAMED = lazy(r"^[ \t]{0,40}(?:(?:const|let|var|my|our|local)[ \t]{1,9})?(\$?[A-Za-z_]\w{0,40})[ \t]{0,9}=(?![=>])[ \t]{0,9}([^\n]{1,400})$", re.M)
_MARKS = "\ue000-\ue0ff"  # one letter of the private area stands for each place while the calls around it are looked at
# Calls that only spell a path: what stands around them decides.
_SPELLS = {"", "join", "path", "posixpath", "windowspath", "purepath", "expanduser", "expandvars", "resolve", "normalize", "normpath", "abspath", "realpath", "str", "fspath", "require", "homedir", "home", "getenv", "get",
           "cwd", "expand_path", "string", "tostring", "url", "fileurltopath", "pathtofileurl", "absolute"}
_CHANGES = {"unlink", "unlinksync", "remove", "removesync", "rm", "rmsync", "rmtree", "rmdir", "rmdirsync", "rename", "renames", "renamesync", "truncate", "truncatesync", "move", "movesync", "link", "linksync", "symlink", "symlinksync",
            "chmod", "chmodsync", "lchmod", "chown", "chownsync", "touch", "rm_f", "rm_rf", "rm_r", "mv", "ln", "ln_s", "ln_sf", "hardlink_to", "symlink_to", "link_to", "os.replace", "file.delete"}
_INTO_FIRST = {"writefile", "writefilesync", "appendfile", "appendfilesync", "createwritestream", "writetextfile", "writetextfilesync", "file_put_contents", "writejson", "writejsonsync", "outputfile", "outputfilesync",
               "file.write", "file.binwrite", "bun.write", "io.write"}  # the file, then what goes into it
_COPIES = {"copy", "copy2", "copyfile", "copyfilesync", "copytree", "copysync", "cp", "cpsync", "cp_r"}  # from, to
_STARTS = {"system", "popen", "run", "call", "check_call", "check_output", "exec", "execsync", "execfile", "execfilesync", "spawn", "spawnsync", "execl", "execlp", "execv", "execvp", "spawnl", "spawnv", "getoutput", "getstatusoutput",
           "shell_exec", "passthru", "proc_open"}
_OWN_CHANGE = lazy(r"[\s)\]]{0,12}(?:\.\s?(?:expanduser|resolve|absolute|with_name|with_suffix)\s?\([^()\n]{0,80}\)[\s)]{0,6}){0,3}\.\s?(?:(?:write_text|write_bytes|unlink|rename|replace|touch|chmod|lchmod|rmdir|symlink_to|hardlink_to|link_to|truncate)\s?\("
                   r"|open\s?\(\s?(?:mode\s?=\s?)?[\"'][rb]{0,2}[wax+])")
_OPENED_TO_WRITE = lazy(r"[\s)\]]{0,12},\s{0,3}(?:mode\s?=\s?)?[\"'][rbt]{0,2}(?:[wax]|\+)|[^\n]{0,60}\bO_(?:WRONLY|RDWR|TRUNC|CREAT|APPEND)\b")
# Ruby and Perl call without brackets: File.delete path, unlink $path, open(my $f, ">", $path)
_WITHOUT_BRACKETS = lazy(r"(?:\b(?:unlink|rename|link|symlink|truncate|chmod)\b|\bFileUtils\s?\.\s?(?!cp|copy|cd|pwd|mkdir|compare)\w{1,20}\b|\bFile\s?\.\s?(?:write|binwrite|delete|unlink|rename|truncate|link|symlink|chmod)\b)[^\n]{0,200}[" + _MARKS + r"]"
                         r"|\bopen\b[^\n]{0,80}[\"']\+?>{1,2}[^\n]{0,80}[" + _MARKS + r"]|\bFile\s?\.\s?open\b[^\n]{0,120}[" + _MARKS + r"][^\n]{0,20},\s{0,3}[\"'][wa]")


def settings_changed(code: str, ending: str) -> str:
    """The settings of an agent, or the folder of this guard, that a program writes, moves, deletes or gives a second name; "" when it
    changes none. It reads what is written out or put together from pieces; a path that comes from somewhere else it cannot know."""
    from .deobfuscate import deobfuscate

    text = _with_names_filled_in(deobfuscate(re.sub(f"[{_MARKS}]", " ", code[:MOST]), "x" + ending))
    said: list[str] = []

    def mark(m: re.Match) -> str:
        if len(said) > 200:
            return m.group()
        said.append(m.group())
        return chr(0xE000 + len(said) - 1)

    text = _PLACE.sub(mark, text)
    whole = len(said)  # from here on: a folder with all the settings in it
    text = _FOLDER.sub(mark, text)
    if not said:
        return ""
    if ending in (".rb", ".pl") and (hit := _WITHOUT_BRACKETS.search(text)):
        return _plain(said[ord(re.search(f"[{_MARKS}]", hit.group()).group()) - 0xE000])
    for at, calls in _calls_around(text):
        n = ord(text[at]) - 0xE000
        if n >= whole and (re.match(r"[\s)]{0,6}[/+]", text[at + 1:at + 9]) or any(c[0].endswith("join") and c[1] > argument for c, argument in calls)):
            continue  # one more piece follows: something else in that folder
        if _OWN_CHANGE.match(text, at + 1):
            return _plain(said[n])
        call, argument = next(((c, a) for c, a in calls if c[0].rsplit(".", 1)[-1] not in _SPELLS), (("", 0), 0))
        full, name = call[0], call[0].rsplit(".", 1)[-1]
        if name in _CHANGES or full in _CHANGES or name == "replace" and not call[1] or argument == 0 and (name in _INTO_FIRST or full in _INTO_FIRST) or argument and name in _COPIES:
            return _plain(said[n])
        if name in ("open", "opensync", "fopen", "fdopen") and not argument and _OPENED_TO_WRITE.match(text, at + 1):
            return _plain(said[n])
        if name in _STARTS and _started_changes(text, at, said):
            return _plain(said[n])
    return ""


def _started_changes(text: str, at: int, said: list[str]) -> bool:
    """Whether the command a program starts, os.system("rm ...") or run(["rm", path]), changes settings: judged as if it were typed."""
    from .effects import changed, second_names, settings

    line = text[text.rfind("\n", 0, at) + 1:(text.find("\n", at) + 1 or len(text))][:4000]
    words = []
    for m in re.finditer(r"([\"'`])((?:\\.|(?!\1)[^\\\n]){0,1000})\1|[" + _MARKS + "]", line):
        words.append(m.group(2) if m.group(1) else _plain(said[ord(m.group()) - 0xE000]))
    command = " ".join(words)
    return any(settings(t.path) for t in changed([command], "")) or bool(second_names([command], ""))


def _plain(said: str) -> str:
    return re.sub(r"[\"'`)}]{1,6}[\s,+/]{1,9}[\"'`]?", "/", said.strip("\"'`")).replace("//", "/")[:120]


def _with_names_filled_in(text: str) -> str:
    """`d = home / '.claude'` and later `d / 'settings.json'`: the name is replaced by what it stands for, when that is a path."""
    for _ in range(3):
        names = {}
        for m, _n in zip(_NAMED.finditer(text), range(60), strict=False):
            value = m.group(2).strip().rstrip(";")
            if re.search(_AGENT + r"|\.personal-anti-hack", value, re.I) and all(c.lower() in _SPELLS for c in re.findall(r"(?<!\w)(\w{1,60})\s?\(", value)):
                names.setdefault(m.group(1), value)
        before = text
        for name, value in list(names.items())[:6]:
            if name.startswith("$"):  # "$d/settings.json"
                text = re.sub(re.escape(name) + r"(?=[\\/])", lambda _, v=value: _last_words(v), text)
            text = re.sub(r"\$?\{\s?" + re.escape(name) + r"\s?\}", lambda _, v=value: _last_words(v), text)
            text = re.sub(r"(?<![\w.$\"'`])" + re.escape(name) + r"(?![\w\"'`]|[ \t]{0,9}=(?!=)|\s?:(?!:))", lambda _, v=value: f"({v})", text)
            if len(text) > 400_000:
                return before
        if text == before:
            break
    return text


def _last_words(value: str) -> str:
    """What the pieces of a path spell, for the middle of a template: home / '.claude' -> .claude"""
    return "/".join(p.strip("/") for p in re.findall(r"[\"'`]([^\"'`\n]{1,80})[\"'`]", value) if p not in ("~", "~/", "HOME", "USERPROFILE"))


def _calls_around(text: str) -> list[tuple[int, list[tuple[list, int]]]]:
    """For each marked place: the calls it stands in, the nearest first, as ([name, commas in it], which argument the place is)."""
    out: list[tuple[int, list[tuple[list, int]]]] = []
    stack: list[list] = []
    quote, i = "", 0
    while i < len(text):
        c = text[i]
        if "\ue000" <= c <= "\ue0ff":
            out.append((i, [(call, call[1]) for call in reversed(stack)]))
        elif quote:
            if c == "\\":
                i += 1
            elif c == quote or c == "\n" and quote != "`":
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            called = re.search(r"((?:[A-Za-z_]\w{0,40}\s?\.\s?)?[A-Za-z_]\w{0,60})\s?$", text[max(0, i - 110):i]) if c == "(" else None
            stack.append([re.sub(r"\s", "", called.group(1)).lower() if called else "", 0])
        elif c in ")]}":
            if stack:
                stack.pop()
        elif c == "," and stack:
            stack[-1][1] += 1
        i += 1
    return out
