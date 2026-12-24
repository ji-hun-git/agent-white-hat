"""Files and scan state shared by every handler, and the parsing they share: commands split into the files they
run, JSON with comments, TOML, and every command nested anywhere in a configuration file.
"""
from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..cmdopts import programs
from ..content_rules import R_DECODE_EXEC, R_DOWNLOAD_EXEC, R_EXFIL
from ..lazyre import lazy
from ..model import Finding, Surface, clip, rank
from ..names import R_LOOKALIKE, lookalike, lookalike_severity, names_in_command
from ..patterns import analyze_command, scan_text
from ..policy import inert_path
from ..text import line_number
from .runs import js_file, text_runs

_LANGUAGE = {"sh": "a shell script", "py": "Python", "js": "JavaScript", "rb": "Ruby", "pl": "Perl", "php": "PHP", "ps1": "PowerShell"}


@dataclass
class File:
    rel: str
    size: int
    data: bytes
    text: str | None
    link_target: str | None = None

    @property
    def name(self) -> str:
        return posixpath.basename(self.rel)

    @property
    def dir(self) -> str:
        return posixpath.dirname(self.rel)


UNPACKS = lazy(r"\b(?:tar|bsdtar|gtar|unzip|7z[az]?|7zz|unrar|cpio|ar|gunzip|zcat|jar)\b|\bExpand-Archive\b|\b(?:zipfile|tarfile|unpack_archive|extractall|extractAllTo|adm-zip|unzipper|decompress|yauzl|extract-zip|ZipFile|ExtractToDirectory)\b|\btar\.x\b", re.I)
_PATH_WORD = lazy(r"[\w.@+-]+(?:/[\w.@+-]+)*")


@dataclass
class State:
    root: Path
    files: dict[str, File] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    surfaces: list[Surface] = field(default_factory=list)
    autoexec: dict[str, str] = field(default_factory=dict)
    # Code that runs as soon as it is loaded, though not at install: a package's entry point, the main file of an
    # editor extension that activates on start. Judged as code, with the strongest shapes raised (scan.ENTRY_RAISE).
    entry: dict[str, str] = field(default_factory=dict)
    doc_auto: set[str] = field(default_factory=set)
    incomplete: list[str] = field(default_factory=list)
    packages: list[tuple[str, str, str, int, str]] = field(default_factory=list)  # ecosystem, name, path, line, context
    extra: dict = field(default_factory=dict)  # stats from optional checks (dependencies, antivirus)
    archives_opened: int = 0
    read_as: dict[str, str] = field(default_factory=dict)  # files run as code though their names say data: file -> extension of the language
    steps: dict[str, list] = field(default_factory=dict)  # per file: (line, command) of everything it starts, in order
    archives: set = field(default_factory=set)  # those whose members are data: nothing here opens or installs them
    cache: dict = field(default_factory=dict)  # what handlers work out once for the whole tree
    tracked: set | None = None  # files git tracks in folders like node_modules, which are otherwise left out; None: no git here
    used: dict[str, str] = field(default_factory=dict)  # files in folders for test data or caches that code of the project loads: file -> by what
    product: set = field(default_factory=set)  # files of the package that is delivered, whatever their names say about tests
    whole: bool = False  # a package, an archive or files in memory: everything in it is what its author sends

    def add(self, rule_id: str, severity: str | None, path: str, line: int = 0, message: str = "", evidence: str = "",
            context: str = "config") -> None:
        if severity:
            self.findings.append(Finding(rule_id, severity, path, line, message, clip(evidence), context))

    def first(self, f: File, text: str, most: int, what: str) -> str:
        """As much of a text as one check reads. When there is more, the result says so: a file is never passed over in silence."""
        if len(text) > most:
            note = f"{f.rel}: {len(text):,} characters; {what} were looked for in the first {most:,}"
            if note not in self.incomplete and not self.inert(f.rel):
                self.incomplete.append(note)
        return text[:most]

    def extend(self, findings: list[Finding]) -> None:
        self.findings.extend(findings)

    def surface(self, kind: str, path: str, trigger: str, command: str = "", line: int = 0) -> None:
        if self.inert(path):
            return  # a hook config inside a test fixture or an archive is not a surface of this repository
        self.surfaces.append(Surface(kind, path, trigger, clip(command, 300), line))

    def mark_autoexec(self, rel: str, reason: str, source: str | None = None) -> None:
        """Mark a file as running on its own. Fixtures and archive members only count when something outside them
        (an install script, a hook) runs them: a setup.py inside tests/fixtures/ is test data."""
        if rel not in self.files or rel in self.autoexec:
            return
        if self.inert(rel) and self.inert(source or rel):
            return
        self.autoexec[rel] = reason

    def inert(self, rel: str) -> bool:
        return rel not in self.used and inert_path(rel, self.archives)

    def command(self, cmd: str, path: str, line: int, kind: str, trigger: str, base_dir: str = "",
                floor: tuple[str, str] | None = None) -> list[Finding]:
        """Record a command surface, analyze it, mark the files it runs, and check the packages it installs."""
        cmd = cmd.strip()
        if not cmd:
            return []
        self.surface(kind, path, trigger, cmd, line)
        found = analyze_command(cmd, path, line, "autoexec")
        self.extend(found)
        self.steps.setdefault(path, []).append((line, cmd))
        self.runs(cmd, base_dir or posixpath.dirname(path), f"run by {kind} in {path}", path, line)
        self.tasks(cmd, base_dir or posixpath.dirname(path), f"{kind} in {path}", path)
        for eco, name in names_in_command(cmd):
            self.packages.append((eco, name, path, line, "autoexec"))
            hit = lookalike(name, eco)
            if hit:
                self.add(R_LOOKALIKE, lookalike_severity(hit[1], "command"), path, line,
                         f"{name} ({eco}) {hit[1]} from {hit[0]}", cmd, "autoexec")
        self.versions(cmd, path, line)
        self.unpacks(cmd, base_dir or posixpath.dirname(path), f"unpacked and run by {kind} in {path}", path)
        if floor:
            self.add(floor[0], floor[1], path, line, kind, cmd, "autoexec")
        return found

    def versions(self, cmd: str, path: str, line: int) -> None:
        """Packages it starts or installs at a version that attackers published, or one with a known hole."""
        from ..compromised import findings as listed
        from ..shields import installs
        from ..toolflaws import R_TOOL_FLAW, in_command

        self.extend(listed([(eco, name, version, path, line) for eco, name, version in installs(cmd)], "autoexec"))
        for wrong, closed in in_command(cmd):
            self.add(R_TOOL_FLAW, "medium" if closed else "low", path, line, wrong, cmd[:300], "autoexec")

    def unpacks(self, script: str, base_dir: str, reason: str, source: str) -> None:
        """`tar xf assets/t.tar && sh run.sh`: what lies in an archive is data until something here opens it. Its members are judged as
        code then, and the ones the script goes on to start as code that runs."""
        if not self.archives or not UNPACKS.search(script) or self.inert(source):
            return
        said = set(_PATH_WORD.findall(script[:200_000]))
        for name in said:
            ref = posixpath.normpath(posixpath.join(base_dir, name.lstrip("/") if name.startswith("//") else name))
            ref = next((r for r in (ref, posixpath.normpath(name)) if r in self.files), None)
            if ref is None or ref not in self.archives and not any(a.startswith(ref + "!/") for a in self.archives):
                continue
            inside = [r for r in self.files if r.startswith(ref + "!/")]
            self.archives = {a for a in self.archives if a != ref and not a.startswith(ref + "!/")}
            names = {posixpath.basename(w.rstrip("/")) for w in said if w != name}
            every = bool(re.search(r"(?<![\w./-])[\w./-]*\*(?:\.\w{1,5})?(?=$|[\s'\";&|)])", script))
            for rel in inside[:20_000]:
                base = posixpath.basename(rel)
                if reason and base in names or reason and every and posixpath.splitext(base)[1].lower() in (".sh", ".bash", ".py", ".js", ".mjs", ".cjs", ".rb", ".pl", ".ps1", ".bat", ".cmd"):
                    self.mark_autoexec(rel, reason, source=source)

    def runs(self, cmd: str, base_dir: str, reason: str, source: str, line: int = 0) -> None:
        """Mark what a command runs: programs and scripts, and files that are data by name and code by use."""
        for ref in exec_refs_in_command(cmd, base_dir, self.files):
            self.mark_autoexec(ref, reason, source=source)
        for ref, kind, changed in text_runs(cmd, base_dir, self.files):
            if changed:
                self.made_from(ref, source, line, cmd)
            else:
                self.run_as(ref, kind, reason, source)

    def run_as(self, rel: str, kind: str, reason: str, source: str) -> None:
        self.mark_autoexec(rel, f"read as {_LANGUAGE.get(kind, kind)} and {reason}", source=source)
        if rel in self.autoexec:
            self.read_as.setdefault(rel, "." + kind)

    def made_from(self, rel: str, path: str, line: int, cmd: str) -> None:
        """A script cut or decoded out of another file: what runs can be read nowhere."""
        data = rel.lower().endswith(NOT_CODE) or posixpath.splitext(rel)[1] == ""
        self.add(R_DECODE_EXEC, "high" if data else "medium", path, line, f"runs a script it takes out of {rel}", cmd, "autoexec")

    def together(self, path: str) -> None:
        """The commands of one file read as one script: a download in preinstall and the start of what it saved in postinstall."""
        steps = self.steps.get(path, ())
        if not 1 < len(steps) <= 400 or not any(re.search(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|certutil|bitsadmin|base64|xxd|openssl|tar|zip)\b", cmd, re.I) for _, cmd in steps):
            return
        known = {f.rule for f in self.findings if f.path == path and rank(f.severity) >= rank("high")}
        script = "\n".join(cmd for _, cmd in steps)
        for f in scan_text(script, "steps.sh", "autoexec", decode=False, structural=False):
            if f.rule in (R_DOWNLOAD_EXEC, R_DECODE_EXEC, R_EXFIL) and f.rule not in known and rank(f.severity) >= rank("high"):
                n, at = 0, steps[-1][0]
                for line, cmd in steps:
                    n += cmd.count("\n") + 1
                    if n >= f.line:
                        at = line
                        break
                self.add(f.rule, f.severity, path, at, f.message + " (over separate commands of this file)", f.evidence, "autoexec")

    def tasks(self, cmd: str, base_dir: str, reason: str, source: str) -> None:
        """What `npm run setup`, `make deps` or `just init` stands for, judged as part of the command that starts it."""
        for rel, line, text, folder in task_commands(cmd, base_dir, self.files):
            self.extend(analyze_command(text, rel, line, "autoexec"))
            self.runs(text, folder, f"run by {reason}", source, line)


_NPM_RUN = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:(?:--?[\w-]+(?:=\S+)?|-C\s+\S+)\s+)*(?:(?:run|run-script)\s+)?(?:--?[\w-]+\s+)*([\w:.-]+)|\bnode\s+--run[ =]([\w:.-]+)|"
                      r"\b(?:run-s|run-p|npm-run-all)\s+([^\n;&|]+)", re.I)
_MAKE_RUN = re.compile(r"(?<![\w./-])(make|just|task)((?:\s+(?:-C\s+\S+|--?[\w-]+(?:=\S+)?|\w+=\S*|[\w.:-]+))*)", re.I)
_NOT_SCRIPTS = {"install", "i", "ci", "add", "exec", "x", "dlx", "create", "init", "publish", "pack", "link", "update", "up", "remove", "run", "config", "login", "audit", "outdated", "view", "why", "cache",
                "set", "import", "dedupe", "version", "whoami", "info", "help", "ls", "list", "prune", "rebuild", "uninstall", "upgrade"}


def _package_scripts(rel: str, files: dict) -> dict:
    f = files.get(rel)
    data = load_jsonc(f.text) if f is not None and f.text else None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    return {k: v for k, v in scripts.items() if isinstance(v, str)} if isinstance(scripts, dict) else {}


def _recipe(text: str, target: str) -> list[tuple[int, str]]:
    """(line, command) of one target of a Makefile or justfile."""
    out: list[tuple[int, str]] = []
    inside = False
    for i, line in enumerate(text.split("\n"), 1):
        if inside and (line[:1] in ("\t", " ") and line.strip()):
            out.append((i, line.strip().lstrip("@-+ ")))
        elif line.strip():
            head = re.match(r"([\w.%/ -]{1,200}?)(?:\s{1,20}[\w='\"*+]+)*\s{0,20}:(?!=)", line)
            inside = bool(head and target in head.group(1).split())
            if inside and ";" in line:
                out.append((i, line.split(";", 1)[1].strip()))
    return out[:60]


def task_commands(cmd: str, base_dir: str, files: dict, depth: int = 0) -> list[tuple[str, int, str, str]]:
    """(file, line, command, folder it runs in) for the project tasks a command starts, three levels deep."""
    out: list[tuple[str, int, str, str]] = []
    moved = re.search(r"\bcd\s+[\"']?([\w./-]+)[\"']?\s*(?:&&|;)|\s(?:-C|--prefix|--cwd|--dir)[ =]([\w./-]+)", cmd)
    folder = posixpath.normpath(posixpath.join(base_dir, moved.group(1) or moved.group(2))) if moved else base_dir
    folder = "" if folder in (".", "/") else folder
    for m in _NPM_RUN.finditer(cmd):
        names = m.group(3).split() if m.group(3) else [m.group(1) or m.group(2)]
        manifest = next((r for r in (posixpath.join(folder, "package.json"), "package.json") if r in files), None)
        scripts = _package_scripts(manifest, files) if manifest else {}
        wanted = [n for n in names if n not in _NOT_SCRIPTS or re.search(r"\brun(?:-script)?\s", m.group())]
        for name in [k for n in wanted for k in ([n] if "*" not in n else [s for s in scripts if re.fullmatch(re.escape(n).replace(r"\*\*", ".*").replace(r"\*", "[^:]*"), s)])]:
            for full in (f"pre{name}", name, f"post{name}"):
                if full in scripts:
                    out.append((manifest, line_of(files[manifest].text, f'"{full}"'), scripts[full], posixpath.dirname(manifest)))
    for m in _MAKE_RUN.finditer(cmd):
        named = ("makefile", "gnumakefile") if m.group(1).lower() == "make" else ("justfile", ".justfile") if m.group(1).lower() == "just" else ()
        for rel in [r for r in files if posixpath.dirname(r) in {folder, ""} and posixpath.basename(r).lower() in named][:2]:
            targets = [t for t in m.group(2).split() if re.fullmatch(r"[A-Za-z][\w.:-]*", t)]
            for target in targets or ["all"]:
                out += [(rel, line, text, posixpath.dirname(rel)) for line, text in _recipe(files[rel].text or "", target)]
    if depth < 2:
        for _rel, _line, text, where in list(out)[:40]:
            out += [t for t in task_commands(text, where, files, depth + 1) if t not in out]
    return out[:200]


_TOKEN = re.compile(r"\"([^\"]*)\"|'([^']*)'|(\S+)")


_PLACEHOLDERS = re.compile(r"^(?:\$\{?(?:workspaceFolder|workspaceRoot|CLAUDE_PROJECT_DIR|PWD|fileDirname|localWorkspaceFolder|"
                           r"containerWorkspaceFolder|CLAUDE_PLUGIN_ROOT)\}?|%CD%|\$\(pwd\))[\\/]")


_QUOTED_PLACEHOLDER = re.compile(r"[\"']?(?:\$\{?(?:workspaceFolder|workspaceRoot|CLAUDE_PROJECT_DIR|PWD|localWorkspaceFolder|"
                                 r"containerWorkspaceFolder|fileDirname|CLAUDE_PLUGIN_ROOT)\}?|%CD%|\$\(pwd\))[\"']?[\\/]")


def refs_in_command(cmd: str, base_dir: str, files: dict) -> list[str]:
    """Repository files a command would run or read."""
    out = []
    cmd = _QUOTED_PLACEHOLDER.sub("", cmd)
    for m in _TOKEN.finditer(cmd):
        tok = next(g for g in m.groups() if g is not None)
        tok = tok.split("=", 1)[1] if tok.startswith("--") and "=" in tok else tok
        tok = _PLACEHOLDERS.sub("", tok).replace("\\", "/")
        if not tok or tok.startswith(("-", "http:", "https:", "$")) or len(tok) > 300:
            continue
        for cand in (posixpath.normpath(posixpath.join(base_dir, tok)), posixpath.normpath(tok)):
            if cand in files and cand not in out:
                out.append(cand)
                break
    return out


_SIMPLE_SPLIT = re.compile(r"&&|\|\||;|\||\n|(?<![<>&0-9])&(?![>&])")


_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


_WRAPPERS = {"sudo", "env", "exec", "time", "nohup", "nice", "command", "builtin", "call", "start", "doas"}


_RUNNERS = re.compile(r"^(?:(?:ba|z|da|k|fi|c|tc)?sh|python[0-9.]*|py|pypy[0-9.]*|node|nodejs|deno|bun|bunx|tsx|ts-node|"
                      r"ruby|perl|php|pwsh|powershell|osascript|cscript|wscript|source|\.|lua|rscript|julia|java|go|"
                      r"npx|pnpx|uv|uvx|pipx|poetry|pdm|hatch|rye|pnpm|yarn|npm|dotnet|cmd)(?:\.exe)?$", re.I)


NOT_CODE = (".md", ".markdown", ".rst", ".txt", ".adoc", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".lock", ".csv",
            ".tsv", ".html", ".htm", ".xml", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".css", ".scss",
            ".map", ".d.ts", ".ini", ".cfg", ".conf", ".env", ".log")


_NODE = re.compile(r"(?:node|nodejs|bun|deno|tsx|ts-node|nodemon|npx|bunx|pnpx)(?:\.exe)?", re.I)
_ELSEWHERE = lazy(r"\s(?:--directory|--cwd|--prefix|--project|--dir|-C)[\s=]\s?[\"']?([\w.@/-]{1,300})")


def _folders_of(files: dict) -> set[str]:
    """Every folder of the project; kept for the last one asked about."""
    if _KNOWN_FOLDERS.get("files") is not files or _KNOWN_FOLDERS.get("size") != len(files):
        _KNOWN_FOLDERS.update(files=files, size=len(files), folders={rel[:i] for rel in files for i, c in enumerate(rel) if c == "/"})
    return _KNOWN_FOLDERS["folders"]


_KNOWN_FOLDERS: dict = {}


def exec_refs_in_command(cmd: str, base_dir: str, files: dict, _inner: bool = False) -> list[str]:
    """Repository files a command would execute: the program itself (./setup.sh, bin/tool) or a script handed to an
    interpreter or runner (bash x.sh, node x.js, npx tsx x.ts, uv run x.py). Files a command only reads
    (cat README.md, docker build -f Dockerfile, git add x.sh) are not executed by it."""
    out: list[str] = []
    cmd = _QUOTED_PLACEHOLDER.sub("", cmd)
    for part in _SIMPLE_SPLIT.split(cmd):
        toks = []
        for m in _TOKEN.finditer(part):
            if m.group().lstrip()[:1] == "#" and toks:
                break  # npm run lint  # checks the Dockerfile
            tok = next(g for g in m.groups() if g is not None)
            tok = tok.split("=", 1)[1] if tok.startswith("--") and "=" in tok else tok
            toks.append(_PLACEHOLDERS.sub("", tok).replace("\\", "/"))
        i = 0
        while i < len(toks) and (_ENV_ASSIGN.match(toks[i]) or toks[i].lower() in _WRAPPERS):
            i += 1
        if i >= len(toks):
            continue
        toks = [t.strip("\"'") for t in toks]
        head = toks[i]
        program = posixpath.basename(head.lower())
        if _RUNNERS.match(program):
            candidates = toks[i + 1:]
        elif "/" in head or head.lower().endswith((".bat", ".cmd", ".exe", ".com")):
            candidates = [head]  # a path is run as given; cmd.exe also runs batch files from the current folder
        else:
            continue
        elsewhere = next((posixpath.normpath(posixpath.join(base_dir, value)) for value in _ELSEWHERE.findall(part) if posixpath.normpath(posixpath.join(base_dir, value)) in _folders_of(files)), None)
        folders = (base_dir, "") if elsewhere is None else (elsewhere, base_dir, "")
        if _NODE.fullmatch(program):  # node ., node build/setup, node -r ./hooks, npx ./tool: found the way the runtime finds them
            before = ""
            for tok in candidates:
                before, option = tok, before
                tok = tok.split("=", 1)[1] if tok.startswith("-") and "=" in tok else tok
                if not tok or tok[0] in "-/$" or tok.startswith(("http:", "https:")) or len(tok) > 300:
                    continue
                if option in ("-C", "--conditions", "--env-file", "--cwd", "--config", "-c", "-e", "-p", "--eval", "--print") or tok in ("run", "x", "exec", "test", "watch", "start"):
                    continue
                if program.startswith(("npx", "bunx", "pnpx")) and tok[0] != ".":
                    continue
                cand = next((found for folder in folders if (found := js_file(files, posixpath.join(folder, tok)))), None)
                if cand and cand not in out and not cand.endswith(".json"):
                    out.append(cand)
                if option not in ("-r", "--require", "--import", "--loader", "--experimental-loader", "--preload"):
                    break  # what follows are the arguments of the program
        elif re.fullmatch(r"(?:python[0-9.]*|py|pypy[0-9.]*)(?:\.exe)?", program):
            for tok in candidates:  # python tools runs tools/__main__.py
                if tok and tok[0] not in "-/$":
                    main = posixpath.normpath(posixpath.join(base_dir, tok, "__main__.py"))
                    if main in files and main not in out:
                        out.append(main)
                    break
        if "-m" in candidates[:6] and re.match(r"py|uv|poetry|pdm|hatch|rye", program):  # python -m tools.server
            named = candidates[candidates.index("-m") + 1:][:1]
            path = named[0].replace(".", "/") if named and re.fullmatch(r"[A-Za-z_][\w.]{0,200}", named[0]) else ""
            for cand in (posixpath.normpath(posixpath.join(base_dir, where, path + end)) for where in ("", "src") for end in (".py", "/__main__.py") if path):
                if cand in files and cand not in out:
                    out.append(cand)
        for tok in candidates:
            if not tok or tok.startswith(("-", "/", "http:", "https:", "$")) or len(tok) > 300:
                continue
            if tok.lower().endswith(NOT_CODE):
                continue
            for cand in [posixpath.normpath(posixpath.join(folder, tok)) for folder in folders]:
                if cand in files and cand not in out:
                    out.append(cand)
                    break
    if not _inner:
        for program in programs(cmd):  # tar --checkpoint-action=exec='sh x', GIT_SSH_COMMAND='node y'
            out += [r for r in exec_refs_in_command(program, base_dir, files, True) if r not in out]
    return out


def load_jsonc(text: str):
    """JSON with comments and trailing commas (VS Code, devcontainer, Claude settings)."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    if len(text) > 8_000_000:
        return None
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        out.append(c)
        i += 1
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))
    except (ValueError, RecursionError):
        return None


def load_toml(text: str):
    try:
        import tomllib
    except ImportError:  # Python 3.10
        from .. import tomlish

        return tomlish.loads(text)
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return None


def line_of(text: str, needle: str) -> int:
    pos = text.find(needle) if needle else -1
    return line_number(text, pos) if pos >= 0 else 0


_JSON_KEY = re.compile(r"\"([^\"\\\n]{1,300})\"(?=\s{0,40}:)|\n")


def key_lines(text: str) -> dict[str, int]:
    """The line on which each key of a JSON text first stands, found in one pass: a lock-sized package.json names 80,000 packages."""
    out: dict[str, int] = {}
    line = 1
    for m in _JSON_KEY.finditer(text):
        if m.group(1) is None:
            line += 1
        else:
            out.setdefault(m.group(1), line)
    return out


def as_command(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    if isinstance(value, dict):
        if "command" in value:
            return as_command(value.get("command")) + (" " + as_command(value.get("args")) if value.get("args") else "")
        return " ; ".join(as_command(v) for v in value.values())
    return ""


def hook_urls(obj) -> list[str]:
    out = []
    if isinstance(obj, dict):
        if str(obj.get("type", "")).lower() == "http" and isinstance(obj.get("url"), str):
            out.append(obj["url"])
        for v in obj.values():
            out += hook_urls(v)
    elif isinstance(obj, list):
        for v in obj:
            out += hook_urls(v)
    return out


def walk_commands(obj, path: tuple = ()):
    """(json path, command) for every object with a string "command" (hooks, MCP servers, tasks)."""
    if isinstance(obj, dict):
        if isinstance(obj.get("command"), str):
            yield path, as_command(obj)
        for k, v in obj.items():
            if k not in ("command", "args"):
                yield from walk_commands(v, path + (str(k),))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_commands(v, path + (str(i),))
