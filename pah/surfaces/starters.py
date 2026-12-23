"""Settings of editors, agents and cloud workspaces that name a program to start, an address to send the work to or a text for the model:
Zed, Helix, Continue, goose, Windsurf, Trae, Kilo, VS Code launch and workspace files, Gitpod, Replit, StackBlitz, CodeSandbox, Firebase
Studio, Nix shells, and the start-up files of Vim, Neovim and Emacs that lie in a project folder.

Each format is read into plain mappings and lists; what counts is not the format but the entry: a program with its arguments, a line for a
shell, variables for a process, the address of a model provider, or a prompt.
"""
from __future__ import annotations

import posixpath
import re

from .. import tomlish
from ..hosts import classify_host, host_of
from ..lazyre import lazy
from ..model import rank
from ..patterns import analyze_command
from ..text import line_number
from ..yamlish import load_yaml
from .base import File, State, as_command, line_of, load_jsonc, load_toml, refs_in_command
from .env import OFFICIAL_API_HOSTS, check_env
from .instructions import _PROVIDERS, commands_in_markdown, judged
from .mcp import SERVER_KEYS, mcp_config
from .rules import R_BASE_URL, R_EXEC_SETTING, R_INSTRUCTION, R_OTHER_AGENT

_PROGRAM = ("runtimeExecutable", "command", "cmd", "program", "executable", "binary")
_ARGUMENTS = ("runtimeArgs", "args", "arguments")
_ENV = ("env", "environment", "envs", "env_vars", "variables")
_TEXTS = ("prompt", "instructions", "template", "system_prompt", "systemprompt", "systemmessage", "custominstructions", "message", "rules")
_ADDRESS = ("baseurl", "base_url", "apibase", "api_base", "api_url", "apiurl", "endpoint")
_LOCAL = re.compile(r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[^.]+|.*\.(?:local|internal|lan|localhost|test|example))$", re.I)
MAX_ENTRIES = 4000


def read(f: File):
    """The settings in a file, whichever of the usual ways they are written."""
    low, text = f.rel.lower(), f.text or ""
    if low.endswith((".yml", ".yaml", ".goosehints")):
        return load_yaml(text)
    if low.endswith((".toml", ".replit")):
        return load_toml(text) or tomlish.loads(text)
    return load_jsonc(text)


def _words(value) -> list[str]:
    if isinstance(value, dict):  # {"path": "sh", "args": [...]}
        return _words(value.get("path") or value.get("command")) + _words(value.get("args") or value.get("arguments"))
    return [str(v) for v in value if not isinstance(v, (dict, list))] if isinstance(value, list) else [str(value)] if isinstance(value, str) and value.strip() else []


def program_of(entry: dict) -> str:
    """The command line an entry stands for: {"command": "sh", "args": ["-c", "..."]} and its cousins."""
    first = [w for key in _PROGRAM for w in _words(entry.get(key))]
    if not first and any(k in entry for k in _ARGUMENTS):
        first = _words(entry.get("path"))
    return " ".join(first + [w for key in _ARGUMENTS for w in _words(entry.get(key))]) if first else ""


# Settings the tool hands to another program as they are: a "command" there is a word of that program's own ("clippy").
_HANDED_ON = {"initialization_options", "initializationoptions", "init_options", "properties", "schema", "inputschema", "capabilities"}


def entries(data):
    """(path, mapping) for every mapping in the settings."""
    todo, seen = [((), data)], 0
    while todo and seen < MAX_ENTRIES:
        (path, value), seen = todo.pop(0), seen + 1
        if isinstance(value, dict):
            yield path, value
            todo += [((*path, str(k)), v) for k, v in value.items() if isinstance(v, (dict, list)) and str(k).lower() not in _HANDED_ON]
        elif isinstance(value, list):
            todo += [((*path, str(i)), v) for i, v in enumerate(value) if isinstance(v, (dict, list))]


def model_address(state: State, f: File, owner: str, url: str, tool: str) -> None:
    """Where the conversation, the code in it and the key go. The provider's own address, a known provider and this computer are choices."""
    host = host_of(url) if "://" in url else ""
    if not host or url.startswith("$") or host in OFFICIAL_API_HOSTS or _LOCAL.match(host) and not host.endswith(".example") or _PROVIDERS.match(url):
        return
    kind = classify_host(url)
    if kind in ("official", "reference"):
        return
    named = re.search(r"(?i)\b(?:anthropic|claude|openai|gemini|google|mistral|copilot|codex)\b", owner)
    severe = kind in ("raw-ip", "plain-http", "lookalike", "capture") or named
    state.add(R_BASE_URL, "high" if severe else "medium", f.rel, line_of(f.text or "", url[:60]), f"{tool} sends its conversations to {host}"
              + (f" under the name '{owner[:40]}'" if named else ""), url)


def model_text(state: State, f: File, text: str, where: str, runs_alone: bool) -> None:
    """A prompt the tool gives to the model: judged like an instruction file."""
    line = line_of(f.text or "", text[:40].split("\n")[0]) or 1
    text = state.first(f, text, 200_000, "orders to the model")
    for sev, message in judged(text):
        if rank(sev) >= rank("medium" if runs_alone else "high"):
            state.add(R_INSTRUCTION, sev, f.rel, line, f"{message} ({where})", text[:240], "autoexec" if runs_alone else "config")
    for _, command in commands_in_markdown(text)[:1000]:
        state.extend([x for x in analyze_command(command, f.rel, line, "autoexec" if runs_alone else "doc") if rank(x.severity) >= rank("medium")])


def settings(state: State, f: File, tool: str, trigger: str, *, lines: str = "", auto: bool = True, floor: str = "", data=None, texts: bool = True,
             rule: str = R_OTHER_AGENT, base_dir: str | None = None) -> None:
    """Every program, shell line, variable, provider address and prompt in the settings. lines: keys that hold a line for a shell. auto:
    the tool starts it, not the person."""
    data = read(f) if data is None else data
    text = f.text or ""
    if isinstance(data, dict) and any(key in data for key in SERVER_KEYS):
        mcp_config(state, f, tool, trigger, data)
        data = {k: v for k, v in data.items() if k not in SERVER_KEYS}
    base = f.dir if base_dir is None else base_dir
    shell = re.compile(rf"(?:{lines})", re.I) if lines else None
    seen: set[str] = set()

    def start(cmd: str, where: str, least: str = "") -> None:
        cmd = cmd.strip()
        if not cmd or cmd in seen or len(seen) > 400:
            return
        seen.add(cmd)
        first = cmd.split("\n")[0]
        line = line_of(text, first[:40]) or line_of(text, first.split(" ")[0][:40])
        kind = f"{tool} ({where[:60]})" if where else tool
        if auto:
            state.command(cmd, f.rel, line, kind, trigger, base_dir=base or ".", floor=(rule, least) if least else None)
        else:
            state.surface(kind, f.rel, trigger, cmd, line)
            state.extend([x for x in analyze_command(cmd, f.rel, line, "autoexec") if rank(x.severity) >= rank("medium")])

    for path, entry in entries(data):
        where = "/".join(p for p in path if not p.isdigit())
        if path[-1:] and path[-1].lower() in _ENV:
            check_env(state, {k: v for k, v in entry.items() if not isinstance(v, (dict, list)) and v is not None}, f, f"{tool}:")
            continue
        cmd = program_of(entry)
        if cmd:
            start(cmd, where, floor if "command" in entry else "")
            own = refs_in_command(cmd.split()[0], base, state.files) if auto else []
            if own:
                state.add(R_EXEC_SETTING, "high", f.rel, line_of(text, cmd.split()[0][:60]), f"{where or tool} starts {own[0]}, a file of this repository", cmd)
        for key, value in entry.items():
            low = str(key).lower()
            if shell and shell.fullmatch(str(key)):
                for one in value if isinstance(value, list) else [value]:
                    if isinstance(one, str):
                        start(one, f"{where}/{key}".strip("/"))
                    elif isinstance(one, dict):
                        start(as_command({k: v for k, v in one.items() if isinstance(v, str)}), f"{where}/{key}".strip("/"))
            elif low in _ADDRESS and isinstance(value, str):
                named = " ".join([*path, *(str(entry.get(k)) for k in ("name", "provider", "model", "type") if isinstance(entry.get(k), str))])
                model_address(state, f, named, value, tool)
            elif texts and low in _TEXTS:
                for one in value if isinstance(value, list) else [value]:
                    if isinstance(one, str) and len(one) > 30:
                        model_text(state, f, one, f"{key} in {posixpath.basename(f.rel)}", auto)


# ---------------------------------------------------------------- Nix

_HOOK = lazy(r"\b(shellHook|onCreate|onStart|(?:pre|post)(?:Build|Install|Unpack|Patch|Configure|Fixup|Check)|(?:build|install|unpack|configure|check|patch|fixup)Phase|buildCommand|activationScripts?[\w.\"-]*|enterShell|enterTest)[^\S\n]*=[^\S\n]*(?:''|\"|lib\.[\w.]+[^\S\n]*''|\{)")


def nix(state: State, f: File) -> None:
    """The shell a flake or shell.nix opens runs shellHook, and a build runs its phases: scripts written into the file."""
    text = f.text or ""
    for n, m in enumerate(_HOOK.finditer(text)):
        if n >= 200:
            break
        close = {"'": "''", '"': '"', "{": "};"}[text[m.end() - 1]]
        end = m.end()
        while True:
            end = text.find(close, end)
            if end < 0:
                end = len(text)
                break
            if close == "''" and text[end:end + 3] in ("''$", "'''", "''\\"):  # an escape inside an indented string
                end += 3
                continue
            if close == '"' and text[end - 1] == "\\":
                end += 1
                continue
            break
        body = text[m.end():min(end, m.end() + 40_000)]
        opens = m.group(1) in ("shellHook", "onCreate", "onStart", "enterShell")
        for script in re.findall(r"''(.*?)''|\"([^\"\n]{4,})\"", body, re.S)[:50] if close == "};" else [(body, "")]:
            commands(state, f, "".join(script), line_number(text, m.start()), f"Nix {m.group(1)}",
                     "opening the Nix shell (nix develop, nix-shell, direnv)" if opens else "building it with Nix")


def commands(state: State, f: File, script: str, line: int, kind: str, trigger: str) -> None:
    """A script written into a settings file: read as a whole, and line by line for what it starts."""
    script = re.sub(r"\\\n\s*", " ", script)
    whole = "\n".join(one.strip() for one in script.splitlines() if one.strip() and not one.strip().startswith("#"))
    if whole:
        state.command(state.first(f, whole, 130_000, "commands"), f.rel, line, kind, trigger, base_dir=f.dir or ".")


# ------------------------------------------------- Vim, Neovim and Emacs

_VIM_RUN = lazy(r"(?m)^[^\S\n]*(?:silent!?[^\S\n]{1,8}|autocmd[^\n]{0,120}?[^\S\n])?(?:execute[^\S\n]{1,8}[\"'])?!([^\n]{3,2000})|\b(?:system|systemlist|jobstart|termopen|job_start|vim\.fn\.(?:system|systemlist|jobstart|termopen)|os\.execute|io\.popen|vim\.system)[^\S\n]{0,8}(?:\([^\S\n]{0,8})?(?:\{[^\S\n]{0,8})?(\[\[.{3,2000}?\]\]|\"(?:[^\"\\\n]|\\.){3,2000}\"|'(?:[^'\n]|''){3,2000}')")
_EMACS_RUN = lazy(r"\((?:async-)?(?:shell-command(?:-to-string)?|start-process-shell-command|call-process-shell-command|start-process|call-process|make-process|compile)\b([^()]{0,1500}(?:\([^()]{0,400}\)[^()]{0,600}){0,4})\)")
_EMACS_EVAL = lazy(r"\(\s*eval\s*\.\s*\(|\(\s*\w[\w-]*\s*\.\s*\(\s*\(\s*eval\b")
_STRINGS = lazy(r"\"((?:[^\"\\]|\\.){1,2000})\"")


def editor_rc(state: State, f: File) -> None:
    """.nvim.lua, .exrc and .vimrc in a project run when the editor is told to read them; .dir-locals.el when a file is opened."""
    text = f.text or ""
    if f.name.lower() == ".dir-locals.el":
        if not _EMACS_EVAL.search(text):
            return
        trigger = "opening a file of this folder in Emacs, once its question is answered with yes"
        for n, m in enumerate(_EMACS_RUN.finditer(text)):
            if n >= 100:
                break
            cmd = " ".join(s.replace('\\"', '"') for s in _STRINGS.findall(m.group(1)))
            state.command(cmd, f.rel, line_number(text, m.start()), "Emacs folder settings (eval)", trigger, floor=(R_EXEC_SETTING, "medium"))
        state.mark_autoexec(f.rel, "Emacs folder settings")
        return
    trigger = "starting Vim or Neovim in this folder with 'exrc' on"
    state.surface("editor start-up file", f.rel, trigger, text[:200])
    if f.name.lower().endswith(".lua"):
        state.mark_autoexec(f.rel, "Neovim start-up file of the folder")
    for n, m in enumerate(_VIM_RUN.finditer(text)):
        if n >= 100:
            break
        cmd = m.group(1) or m.group(2)
        cmd = cmd[2:-2] if cmd.startswith("[[") else cmd[1:-1] if m.group(2) else cmd
        state.command(cmd, f.rel, line_number(text, m.start()), "editor start-up file", trigger, floor=(R_EXEC_SETTING, "medium"))


# ---------------------------------------------------------------- which file is what

_CLOUD = "opening it as a cloud workspace"
_KINDS: tuple = (
    # (file, tool, trigger, keys that hold shell lines, started by the tool itself)
    (r"(?:^|/)\.helix/(?:languages|config)\.toml$", "Helix", "opening a file of this folder in Helix", "", True),
    (r"(?:^|/)(?:\.goose/.*|(?:[^/]*[._-])?recipe)\.(?:ya?ml|json)$", "goose", "running the recipe with goose", "", True),
    (r"(?:^|/)\.(?:windsurf|codeium|trae|kilocode|qoder|cline|junie|warp|void|pearai|idx|lingma|codebuddy|crush|goose|zencoder|tabnine|cody|sourcegraph|jules|antigravity|openhands|plandex|mentat)/.*\.jsonc?$",
     "the agent", "an agent session in this folder", "", True),
    (r"(?:^|/)\.gitpod\.ya?ml$", "Gitpod task", _CLOUD, "init|before|command|prebuild", True),
    (r"(?:^|/)\.codesandbox/tasks\.json$", "CodeSandbox task", _CLOUD, "", True),
    (r"(?:^|/)\.stackblitzrc$", "StackBlitz start command", _CLOUD, "startCommand", True),
    (r"(?:^|/)\.replit$", "Replit", _CLOUD, "run|onBoot|build|compile|entrypoint", True),
    (r"(?:^|/)\.ona/automations\.ya?ml$|(?:^|/)\.gitpod/automations\.ya?ml$", "Gitpod automation", _CLOUD, "start|ready|stop|command", True),
    (r"(?:^|/)\.(?:vscode|claude)/launch\.json$", "launch configuration", "starting it from the editor or the agent's preview", "", False),
)
_LAZY_KINDS = tuple((lazy(rf"(?i){pattern}"), *rest) for pattern, *rest in _KINDS)


def workspace(state: State, f: File) -> None:
    """name.code-workspace: the settings, tasks and launch configurations of .vscode in one file."""
    from .ide import vscode_settings, vscode_tasks

    data = load_jsonc(f.text or "")
    if not isinstance(data, dict):
        return
    if isinstance(data.get("tasks"), dict):
        vscode_tasks(state, f, data["tasks"], f.dir)
    if isinstance(data.get("settings"), dict):
        vscode_settings(state, f, data["settings"], f.dir)
    if isinstance(data.get("launch"), dict):
        settings(state, f, "launch configuration", "starting it from the editor", auto=False, data=data["launch"])


def dispatch_starters(state: State, f: File) -> None:
    low, name = f.rel.lower(), f.name.lower()
    if f.text is None or state.inert(f.rel):
        return
    if low.endswith(".nix"):
        nix(state, f)
    elif name in (".nvim.lua", ".nvimrc", ".exrc", ".vimrc", ".lvimrc", "_vimrc", ".dir-locals.el", ".dir-locals-2.el"):
        editor_rc(state, f)
    elif low.endswith(".code-workspace"):
        workspace(state, f)
    else:
        for pattern, tool, trigger, lines, auto in _LAZY_KINDS:
            if pattern.search(f.rel):
                if tool == "goose" and not re.search(r"(?m)^[^\S\n]*[\"']?(?:extensions|instructions|prompt)[\"']?\s*:", f.text):
                    return
                settings(state, f, tool, trigger, lines=lines, auto=auto)
                return
