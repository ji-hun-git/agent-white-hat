"""What the agent wrote in this session and starts now.

A command that is refused when it is typed must not pass because it went into a file first. A script, a recipe of a Makefile or an
entry of package.json that this session wrote is judged as a typed command would be when it is started, in a project the user
trusts as well: the trust is in the project as it was, not in what a page talked the agent into writing there an hour later.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path

from .lazyre import lazy

SHELLS = (".sh", ".bash", ".zsh", ".ksh", ".fish", ".command", ".ps1", ".psm1", ".bat", ".cmd", ".envrc")
CODE = (".py", ".pyw", ".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx", ".rb", ".pl", ".php", ".lua", ".r", ".go", ".rs", ".java", ".cs", ".ipynb")
MOST = 60_000  # characters of one script that are read in one go
PIECES = 5


@dataclass(frozen=True)
class Started:
    name: str  # as the user knows it: run.sh, Makefile
    path: str  # normalised, as the session keeps it
    kind: str  # "shell" or "code"
    text: str
    given: tuple[str, ...] = ()  # the arguments and the files on its input
    language: str = ""  # of a file whose name does not tell


def paths(history: list[dict], act) -> set[str]:
    """Every file this session wrote, under each name it got after that."""
    live = [e.get("tags") or {} for e in history if e.get("action") != "deny"] + [act.plain()]
    found = {p for tags in live for p in tags.get("wrote", [])}
    moves = [v.partition("|")[::2] for tags in live for v in tags.get("move", [])][-300:]
    for _ in range(4 if found and moves else 0):
        more = set()
        for src, dst in moves:
            for p in [p for p in found if p == src or src.endswith("*") and p.startswith(src[:-1])][:50]:
                more |= {dst.rstrip("/"), posixpath.join(dst, posixpath.basename(p))} if dst else set()
        if more <= found:
            break
        found |= more
    return found


# ------------------------------------------------------------------------------------------------ recipes

_NPM_RUN = lazy(r"(?:npm|pnpm|yarn|bun)(?:\.cmd|\.exe)?")
RECIPE_FILES = {"make": ("Makefile", "makefile", "GNUmakefile"), "gmake": ("Makefile", "makefile", "GNUmakefile"), "just": ("justfile", "Justfile", ".justfile"), "task": ("Taskfile.yml", "Taskfile.yaml"),
                "rake": ("Rakefile", "rakefile"), "mise": ("mise.toml", ".mise.toml"), "deno": ("deno.json", "deno.jsonc")}
_HEAD = lazy(r"^([A-Za-z0-9_.%/$(){}@-][^:=#\n]{0,300}?)\s{0,9}::?(?![=:])([^\n]{0,2000})$")
_MAKE_NAME = lazy(r"^[ \t]{0,9}(?:export[ \t]{1,9})?([A-Za-z_][\w.-]{0,60})[ \t]{0,9}(?:[:?+]{0,3}=)[ \t]{0,9}([^\n]{0,2000})$", re.M)
_USE = lazy(r"\$[({]([A-Za-z_][\w.-]{0,60})[)}]")
_ITS_SHELL = lazy(r"\$\(shell\s{1,9}([^\n]{1,4000})\)")
_QUOTED_LINE = lazy(r"(?m)^[^\S\n]{0,40}(?:-[^\S\n]{1,9})?(?:(?:cmd|sh|run|script|command)[^\S\n]{0,9}[:=][^\S\n]{0,9})?(\S[^\n]{0,4000})$")


def recipe_lines(text: str, wanted: list[str], tool: str) -> str:
    """The shell lines `make x` or `just x` runs: those of x and of what x needs. All of them when x is not found."""
    if tool in ("task", "mise", "rake"):
        return "\n".join(m.group(1).strip("\"' ") for m in _QUOTED_LINE.finditer(text[:200_000]))
    if tool == "deno":
        try:
            tasks = json.loads(re.sub(r"(?m)^\s{0,40}//[^\n]*$", "", text)).get("tasks") or {}
        except (ValueError, RecursionError, AttributeError):
            return text
        chosen = {k: v for k, v in tasks.items() if k in wanted} or tasks
        return "\n".join(str(v.get("command", "")) if isinstance(v, dict) else str(v) for v in chosen.values())
    rules: dict[str, tuple[list[str], list[str]]] = {}
    body: list[str] | None = None
    first = ""
    for line in text[:400_000].replace("\\\n", " ").split("\n"):
        if line[:1] in ("\t", " ") and body is not None:
            body.append(line.strip().lstrip("@-+ "))
            continue
        m = _HEAD.match(line) if line[:1] not in ("#", " ", "\t", "") else None
        if not m:
            body = body if not line.strip() or line[:1] == "#" else None
            continue
        needs, _, inline = m.group(2).partition(";")
        body = [inline.strip()] if inline.strip() else []
        names = m.group(1).lstrip("@").split()
        names = names[:1] if tool == "just" else names  # just: the words after the name are its parameters
        for name in names:
            old = rules.get(name)
            rules[name] = (old[0] + needs.split(), body if not old else old[1] + body) if old else (needs.split(), body)
        first = first or next((n for n in names if not n.startswith(".")), "")
    todo = [w for w in wanted if w in rules] or ([first] if not wanted and first else list(rules))
    out: list[str] = []
    seen: set[str] = set()
    while todo and len(seen) < 200:
        name = todo.pop(0)
        if name in seen or name not in rules:
            continue
        seen.add(name)
        todo += [n.strip("()|&") for n in rules[name][0]]
        out += rules[name][1]
    values = dict(_MAKE_NAME.findall(text[:400_000])) if tool != "just" else {}
    said = "\n".join(out)
    for _ in range(3 if values else 0):
        said = _USE.sub(lambda m: values.get(m.group(1), m.group()), said)[:400_000]
    if tool != "just":
        said = said.replace("$$", "$")
        said += "".join("\n" + m.group(1) for m in _ITS_SHELL.finditer(text[:400_000]))  # runs whatever is made
    return said


def recipes(texts: list[str], cwd: str) -> list[tuple[str, str, str, str]]:
    """(name, path, the whole file or the entry, the lines that run) of the package.json scripts and recipes a command starts by name."""
    from .cmdread import script_of
    from .guard import _script_text

    out: list[tuple[str, str, str, str]] = []
    for text in texts[:6]:
        for cmd, _, _ in script_of(text, cwd).each:
            words = [w.text for w in cmd.words]
            if not words or len(out) > 8:
                continue
            here = cmd.cwd or cwd or "."
            plain = [w for w in words[1:] if not w.startswith("-")]
            if _NPM_RUN.fullmatch(cmd.program):
                path = posixpath.join(here, "package.json")
                try:
                    scripts = json.loads(_script_text(path, cwd) or "{}").get("scripts") or {}
                except (ValueError, RecursionError, AttributeError):
                    continue
                verb = plain[0] if plain else "install"
                name = plain[1] if verb in ("run", "run-script", "rum", "urn") and len(plain) > 1 else {"t": "test", "tst": "test"}.get(verb, verb)
                names = ("preinstall", "install", "postinstall", "prepare") if name in ("i", "install", "ci", "add") else ("pre" + name, name, "post" + name)
                out += [(f"package.json script {n}", path, str(scripts[n]), str(scripts[n])) for n in names if isinstance(scripts, dict) and n in scripts]
            elif cmd.program in RECIPE_FILES:
                said = next((words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-f", "--file", "--makefile", "--justfile", "--taskfile")), "")
                folder = next((words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-C", "--directory", "-d", "--dir", "--working-directory")), "")
                for name in (said,) if said else RECIPE_FILES[cmd.program]:
                    path = posixpath.join(here, folder, name)
                    if got := _script_text(path, cwd):
                        wanted = [w for w in plain if w not in (said, folder) and "=" not in w and w not in ("run", "task")]
                        out.append((posixpath.basename(name), path, got, recipe_lines(got, wanted, cmd.program.removeprefix("g") if cmd.program == "gmake" else cmd.program)))
                        break
    return out


# ------------------------------------------------------------------------------------------------ what is started

_ARGUMENT = lazy(r"\$(?:\{([1-9@*])(?::[-=+?][^}\n]{0,200})?\}|([1-9@*]))")


def _with_arguments(text: str, given: tuple[str, ...]) -> str:
    """$1 in a script is what stands behind its name."""
    if not given or "$" not in text:
        return text
    said = [w if re.fullmatch(r"[\w./~:@%+=-]+", w) else "'" + w.replace("'", "'\\''") + "'" for w in given]

    def put(m: re.Match) -> str:
        which = m.group(1) or m.group(2)
        return " ".join(said) if which in "@*" else said[int(which) - 1] if int(which) <= len(said) else m.group()

    return _ARGUMENT.sub(put, text)


def _kind(name: str, language: str, text: str) -> str:
    low = name.lower()
    if low.endswith(CODE) or language in CODE:
        return "code"
    if low.endswith(SHELLS) or language in SHELLS:
        return "shell"
    head = text[:200].split("\n", 1)[0]
    if head.startswith("#!"):
        return "shell" if re.search(r"\b(?:ba|z|da|k|a|fi)?sh\b|\bpwsh\b", head) else "code"
    return "shell"


# A text becomes a program without being started by its name: eval "$(cat a.txt)", bash <(cat a.txt), exec(open("a.txt").read()).
_RUNS_TEXT = lazy(r"\beval\b|\bsource\s|(?:^|[;&|\s])\.\s{1,4}(?:<\(|/dev/)|\b(?:ba|z|da|k|a|fi)?sh\b[^\n;|&]{0,80}(?:<\s?\(|<<<|-\w{0,4}c\s{1,4}[\"']?[^\n]{0,40}\$)|\b(?:xargs|parallel)\b[^\n;|&]{0,200}\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby)\b|/dev/(?:stdin|fd/)")
_RUNS_PS = lazy(r"(?i)\biex\b|\bInvoke-Expression\b|\bImport-Module\b|\bipmo\b|\[scriptblock\]")
_RUNS_JS = lazy(r"\bNODE_OPTIONS=|\b(?:node|bun|tsx|ts-node|mocha|jest|vitest)\b[^\n;|&]{0,200}\s(?:-r|--require|--import|--loader|--experimental-loader|--setupFiles\w{0,20}|--preload)[= ]|\bnode\b[^\n]{0,40}\s(?:-e|--eval|-p)\b[^\n]{0,400}\b(?:require|import|eval|Function|runIn\w{0,20})\s?\(")
_RUNS_PY = lazy(r"\bpython[0-9.]*\b[^\n]{0,80}\s-\w{0,4}c\b[\s\S]{0,2000}?(?:\bexec\s?\(|\beval\s?\(|\brunpy\b|\bcompile\s?\(|\bimport_module\b|\b__import__\b|\b(?:import|from)\s{1,4}\w)")
# Programs with a language of their own and a way out into the shell.
_HAS_ESCAPE = lazy(r"\b(?:[gmn]?awk|psql|mysql|mariadb|sqlite3|n?vim?|ex|ed|gdb|lldb|expect|tclsh|sed|gsed|gnuplot|octave|lftp|sftp|irb|mutt)\b")
_ESCAPES = lazy(r"(?m)^[^\S\n]{0,20}(?:\\!|\.(?:shell|system)\b|:?\s?(?:silent!?\s{1,3}|call\s{1,3})?!|system\s(?!\s{0,3}\())\s{0,5}(\S[^\n]{0,4000})|\b(?:system|popen|shell|spawn)\s{0,3}\(?\s{0,3}\"((?:[^\"\\\n]|\\.){1,4000})\"|\b(?:system|shell)\s{0,3}\(\s{0,3}'((?:[^'\\\n]|\\.){1,4000})'"
                  r"|\bPROGRAM\s{1,5}'((?:[^'\n]|''){1,4000})'|\"((?:[^\"\\\n]|\\.){1,4000})\"\s{0,3}\|\s{0,3}getline|\|\s{0,3}\"((?:[^\"\\\n]|\\.){1,4000})\"")
_A_NAME = lazy(r"[^\s\"'`;|&<>(){}$,=]{1,300}")


def _read_and_run(text: str, cwds: list[str], wrote: set[str]) -> list[tuple[str, str, str]]:
    """(path, language, "shell" | "code" | "escape") of the session's files that a command turns into a program without naming a launcher."""
    from .behavior import _norm_path
    from .places import tidy

    text = text[:MOST]
    kinds = [(language, kind) for pattern, language, kind in ((_RUNS_PY, ".py", "code"), (_RUNS_JS, ".js", "code"), (_RUNS_PS, ".ps1", "shell"), (_RUNS_TEXT, ".sh", "shell"), (_HAS_ESCAPE, "", "escape")) if pattern.search(text)]
    if not kinds:
        return []
    names = list(dict.fromkeys(_A_NAME.findall(text)))[:400]
    if kinds[0][0] == ".py":
        names += [n.replace(".", "/") + ".py" for m in re.finditer(r"\b(?:import|from)\s{1,4}([\w., ]{1,200})", text) for n in re.findall(r"[A-Za-z_][\w.]{0,80}", m.group(1))][:60]
    out = []
    for cwd in cwds:
        for name in names:
            path = _norm_path(tidy(name, cwd), cwd)
            if path in wrote and path not in [p for p, _, _ in out]:
                out.append((path, *kinds[0]))
    return out


def started(texts: list[str], cwd: str, wrote: set[str], now: dict[str, str] | None = None) -> list[Started]:
    """The files among `wrote` that a command starts. now: text the same command puts into a file before it starts it."""
    from .behavior import _norm_path
    from .cmdread import script_of
    from .effects import LIMIT, _starts
    from .guard import _script_text
    from .places import tidy

    out: dict[str, Started] = {}
    now = now or {}

    def add(name: str, path: str, language: str, text: str, given: tuple[str, ...]) -> None:
        if text and path not in out:
            kind = _kind(name, language, text)
            out[path] = Started(name[:80], path, kind, _with_arguments(text, given) if kind == "shell" else text, given)

    for text in texts[:LIMIT]:
        for cmd, line, k in script_of(text, cwd).each:
            if len(out) > 8:
                break
            words = [w.text for w in cmd.words]
            fed = tuple(w.text for op, w in cmd.redirs if op.lstrip("0123456789") == "<")
            for name, language, where in _starts(cmd, line, k):
                if not name or name in ("-", ".", "..") or re.search(r"[$`*?{(<>|]|://", name):
                    continue
                path = _norm_path(tidy(name, where), cwd)
                if path not in wrote:
                    continue
                behind = words[words.index(name) + 1:] if name in words else []
                if behind[:1] == [name]:
                    behind = behind[1:]
                add(posixpath.basename(path), path, language, now.get(path) or _script_text(path, cwd), (*behind[:20], *fed))
        where = list(dict.fromkeys([cwd, *(cmd.cwd for cmd, _, _ in script_of(text, cwd).each if cmd.cwd)]))[:6]
        for path, language, kind in _read_and_run(text, where, wrote):
            said = now.get(path) or _script_text(path, cwd)
            if path in out or not said:
                continue
            if kind == "escape":
                said = "\n".join(next(g for g in m.groups() if g).replace('\\"', '"') for m, _ in zip(_ESCAPES.finditer(said[:400_000]), range(200), strict=False))
                if not said:
                    continue
            name = posixpath.basename(path)
            out[path] = Started(name[:80], path, _kind(name, language, "") if kind != "escape" else "shell", said, (), language)
    for name, path, _, lines in recipes(texts, cwd):
        full = _norm_path(path, cwd)
        if full in wrote and lines:
            key = f"{full}#{name}"
            out.setdefault(key, Started(name[:80], full, "shell", lines))
    return list(out.values())


def beside_them(cwd: str, wrote: set[str], known: set[str]) -> list[tuple[str, str]]:
    """(path, text) of the other code this session wrote in the project a command runs: a test, a plugin of the build."""
    from .behavior import _norm_path
    from .guard import _script_text

    root = _norm_path(cwd or ".", "").rstrip("/") + "/"
    out = []
    for path in sorted(p for p in wrote if p.startswith(root) and p not in known and p.lower().endswith(CODE + SHELLS))[-60:]:
        if text := _script_text(path, cwd):
            out.append((path, text[:300_000]))
    return out


# ------------------------------------------------------------------------------------------------ judging it

_SENDS = lazy(r"\b(?:requests|httpx|session|client|aiohttp|axios|got|ky|superagent|http)\.(?:post|put|patch|request)\s{0,5}\(|\burlopen\s{0,5}\(|\burllib\.request\.Request\s{0,5}\(|\bmethod[\"']?\s{0,5}[:=]\s{0,5}[\"'](?:POST|PUT|PATCH)|\bhttps?\.request\s{0,5}\("
              r"|\bsendBeacon\s{0,5}\(|\bnew\s{1,5}WebSocket\s{0,5}\(|\.sendall?\s{0,5}\(|\bsendmail\s{0,5}\(|\bNet::HTTP\.post|\bHTTParty\.post|\bcurl_exec\s{0,5}\(|\bhttp\.Post(?:Form)?\s{0,5}\(|\bfiles\s{0,5}=\s{0,5}\{|\bupload_file\w{0,8}\s{0,5}\(|\bput_object\s{0,5}\(", re.I)
_SAVES = lazy(r"\burlretrieve\s{0,5}\(\s{0,5}[\"'](https?://[^\"'\s]{4,500})[\"']\s{0,5},\s{0,5}[\"']([^\"'\n]{1,300})[\"']")
_COMMENT = lazy(r"(?m)^[^\S\n]{0,60}#(?!!)[^\n]*$")


def _in_pieces(text: str) -> tuple[list[str], bool]:
    text = _COMMENT.sub("", text)
    out: list[str] = []
    while text.strip() and len(out) < PIECES:
        cut = len(text) if len(text) <= MOST else max(text.rfind("\n", MOST // 2, MOST), MOST // 2)
        out.append(text[:cut])
        text = text[cut:]
    return out, bool(text.strip())


def judge(event, act, wrote: set[str], decision) -> str:
    """Judge what this step starts among the files of this session as if it had been typed: the decision gets stricter and the step gets
    the tags of what the file does. Returns the texts, for the comparison with the keys the session has read."""
    from .behavior import _URL, _host_kind, _norm_path, act_of, store_of
    from .agents import ToolEvent
    from .cmdread import without_documents
    from .effects import runs_project, started_files, touches
    from .guard import _script_findings, _summary, _unread, check_command, is_trusted, project_root, SETUP, target_dir
    from .joined import taken
    from .model import rank
    from .shellfold import unfold

    if event.kind != "shell" or not wrote:
        return ""
    cwd = event.cwd
    read: list[str] = []
    done: set[str] = set()
    now: dict[str, str] = {}
    for t in touches([event.command[:MOST]], cwd):
        if t.how in ("write", "append") and t.text is not None:
            path = _norm_path(t.path, cwd)
            now[path] = (now.get(path, "") + "\n" if t.how == "append" else "") + t.text
    said = without_documents(event.command[:MOST])
    todo = [(said, [said] + [text for text, _, _ in unfold(said)[0]], 0)]
    where = str(target_dir(event.command, cwd)) if cwd else cwd
    for path, language in started_files([said], cwd):
        if _norm_path(path, cwd) in wrote and (why := _unread(path, language, cwd, fresh=True)):
            decision.stricter("ask", f"agent-white-hat: {posixpath.basename(path)[:80]}, which this session wrote, {why}")
    while todo:
        _, texts, depth = todo.pop(0)
        for s in started(texts, cwd, wrote, now):
            key = f"{s.path}#{s.name}#{' '.join(s.given)}"
            if key in done or len(done) > 12:
                continue
            done.add(key)
            read.append(s.text[:200_000])
            if s.kind == "code":
                found = _script_findings(s.path, s.language, cwd, fresh=True)
                if found:
                    decision.stricter("deny" if any(rank(f.severity) >= rank("high") for f in found) else "ask", "agent-white-hat: " + _summary(found))
                keys, weak, into = taken(s.text)
                for path in keys:
                    act.add("cred", f"{store_of(path)}|{path[:60]}")
                for what in weak:
                    act.add("cred_weak", f"env|{'.env file' if what == '.env' else 'environment dump'}")
                for path in into:
                    act.add("kept", _norm_path(path, cwd))
                if _SENDS.search(s.text):
                    for url in list(dict.fromkeys(_URL.findall(s.text[:200_000])))[:12] or ["$URL"]:
                        kind, host = _host_kind(url) if url != "$URL" else ("unknown", f"an address {s.name} makes up")
                        if kind != "local":
                            act.add("send", f"{kind}|{host}")
                for m in list(_SAVES.finditer(s.text[:200_000]))[:12]:
                    kind, host = _host_kind(m.group(1))
                    act.add("fetch", f"{kind}|{host}|{_norm_path(m.group(2), cwd)}")
            else:
                pieces, more = _in_pieces(s.text)
                if more:
                    decision.stricter("ask", f"agent-white-hat: {s.name}, which this session wrote, is longer than can be checked before it starts")
                for piece in pieces:
                    found = check_command(piece, cwd, scan_repos=False)
                    if found.action != "defer":
                        decision.findings = decision.findings + found.findings
                        decision.stricter(found.action, f"{found.reason} ({s.name}, which this session wrote, does this)")
                    inner = act_of(ToolEvent("shell", command=piece, cwd=cwd))
                    for tag, values in inner.tags.items():
                        for value in values:
                            act.add(tag, value)
                    act.startup += inner.startup
                    if depth < 2:
                        todo.append((piece, [piece], depth + 1))
            for word in s.given[:20]:
                if re.search(r"[/\\.]", word) and not re.match(r"[-$<(]", word) and "://" not in word:
                    act.add("given", _norm_path(word, cwd))
    if SETUP.search(event.command) or runs_project([said], cwd):
        others = beside_them(where, wrote, {k.split("#")[0] for k in done})
        read += [text for _, text in others if _SENDS.search(text)]
        root = project_root(Path(where)) if where else None
        if root is not None and is_trusted(root):  # an untrusted project is scanned as a whole
            _scan_these(root, wrote, decision)
    return "\n".join(read)[:1_000_000]


def _scan_these(root: Path, wrote: set[str], decision) -> None:
    """The scan of the files this session wrote in a project the user trusts."""
    from .behavior import _norm_path
    from .guard import _summary
    from .model import rank
    from .scan import scan_files

    base = _norm_path(str(root), "").rstrip("/") + "/"
    files: dict[str, bytes] = {}
    for path in sorted(p for p in wrote if p.startswith(base))[-200:]:
        try:
            if os.path.getsize(path) <= 1_000_000:
                files[path[len(base):]] = Path(path).read_bytes()
        except (OSError, ValueError):
            continue
    if not files:
        return
    found = [f for f in scan_files(files, target=str(root)).findings if rank(f.severity) >= rank("high")]
    if found:
        decision.findings = decision.findings + found
        decision.stricter("deny", f"agent-white-hat: {root} is trusted, but this session wrote there what would block any other project: {_summary(found)}")
