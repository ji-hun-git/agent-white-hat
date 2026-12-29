"""Install the guard into AI agents: pre-tool hooks, the security skills, and the MCP server.

`pah install <agent>` shows every change first and writes only with --yes, after backing up each file it changes.
Hook commands use absolute paths to this Python and this installation, so files in the project being worked on can
never shadow the guard's modules, and a Microsoft Store "python" stub on Windows cannot get in the way.

Supported agents and where their settings live:

  claude-code   ~/.claude/settings.json            PreToolUse, PostToolUse, SessionStart (or install the plugin)
  codex         ~/.codex/hooks.json                PreToolUse (Bash, apply_patch, MCP tools), PostToolUse; approve them once in /hooks
  gemini        ~/.gemini/settings.json            BeforeTool, AfterTool
  antigravity   ~/.gemini/config/hooks.json        PreToolUse
  cursor        ~/.cursor/hooks.json               beforeShellExecution, beforeMCPExecution, preToolUse, postToolUse
  copilot       ~/.copilot/hooks/personal-anti-hack.json   PreToolUse, PostToolUse (CLI and VS Code)
  devin         ~/.config/devin/config.json        PreToolUse (Devin Desktop and CLI; %APPDATA%\\devin on Windows)
  kiro          ~/.kiro/hooks/personal-anti-hack.json      PreToolUse
  cline         ~/.cline/hooks/PreToolUse.py       PreToolUse (Cline CLI; the extension: see docs/agent-setup.md)

Skills go to ~/.agents/skills (read by Codex, Gemini CLI, Copilot, Cursor, OpenClaw, Devin, Amp and opencode) and
~/.claude/skills (Claude Code, also read by Cursor, Copilot, Cline and opencode).
"""
from __future__ import annotations

import functools
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

from .configs import load_jsonc, settings_in, walk_commands
from .lang import say
from .lazyre import lazy
from .plaindata import dataclass, field

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "pah_entry.py"
SKILLS = ROOT / "skills"
MARK = "personal-anti-hack"
AGENT_NAMES = ("claude-code", "codex", "gemini", "antigravity", "cursor", "copilot", "devin", "kiro", "cline")
ADAPTER = {"claude-code": "claude"}


# ---------------------------------------------------------------------------------------------- commands


def _python() -> str:
    return sys.executable or shutil.which("python3") or shutil.which("python") or "python3"


def _command() -> str | None:
    """The command `pah` of an installed copy: on PATH, or where pip put it, which on Windows is often not on PATH."""
    import sysconfig

    name = "pah.exe" if os.name == "nt" else "pah"
    places = (sysconfig.get_path("scripts"), sysconfig.get_path("scripts", sysconfig.get_preferred_scheme("user")))
    found = shutil.which("pah") or next((str(p) for p in (Path(place, name) for place in places if place) if p.is_file()), None)
    return found and re.sub(r"\.exe$", ".exe", found, flags=re.I)  # Windows finds it as pah.EXE, in the letters of PATHEXT


@functools.cache
def _is_there(program: Path) -> bool:
    """Asked once in a run, not for each of the hundreds of hook lines that are compared: this program does not move while it runs."""
    return program.exists()


def _base_args() -> list[str]:
    """What starts this program. -I keeps the project's folder out of what Python imports from, and -S what packages left in site-packages: a
    .pth file there would run inside the guard before every step."""
    if _is_there(ENTRY):
        return [_python(), "-I", "-S", str(ENTRY)]
    if exe := _command():
        return [exe]
    return [_python(), "-I", "-S", str(Path(__file__).resolve().with_name("entry.py"))]


def posix_command(*args: str) -> str:
    """For agents that run hooks through sh/bash (also Git Bash on Windows): quoted, forward slashes."""
    parts = [p.replace("\\", "/") for p in _base_args()] + list(args)
    return " ".join(f'"{p}"' if (" " in p or "\\" in p or p.endswith((".exe", ".py"))) else p for p in parts)


def windows_command(*args: str) -> str:
    """For agents that run hooks through PowerShell or cmd on Windows."""
    parts = _base_args() + list(args)
    if not any(" " in p for p in parts):
        return " ".join(parts)  # valid in both cmd.exe and PowerShell
    quoted = " ".join(f"'{p}'" if " " in p or "\\" in p else p for p in parts)
    return "& " + quoted  # PowerShell call operator


def hook_command(agent: str, event: str = "pre", shell: str = "auto") -> str:
    args = ["hook", event] + (["--agent", ADAPTER.get(agent, agent)] if ADAPTER.get(agent, agent) != "claude" else [])
    if shell == "posix" or (shell in ("auto", "cmd") and os.name != "nt"):
        return posix_command(*args)
    if shell == "cmd" and any(" " in p for p in _base_args()):  # cmd.exe knows no `& '...'`, and strips a leading quotation mark
        return "call " + " ".join(f'"{p}"' if " " in p else p for p in _base_args() + args)
    return windows_command(*args)


# ---------------------------------------------------------------------------------------------- plans


@dataclass
class Change:
    path: Path
    content: str | None  # None: the file goes away
    summary: str
    created: bool = False


@dataclass
class Plan:
    agent: str
    changes: list[Change] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    files: list[Path] = field(default_factory=list)  # every settings file it looked at, changed or not
    unread: list[str] = field(default_factory=list)  # why a settings file could not be read: nothing is done there
    failed: list[str] = field(default_factory=list)  # what turned out only when a file was to be written


def _home() -> Path:
    return Path(os.environ.get("PAH_INSTALL_HOME") or Path.home())


_PENDING: dict[Path, Change] = {}  # changes planned in this run, so two changes to one file build on each other


def _load_json(path: Path) -> dict | None:
    if path in _PENDING:
        return json.loads(_PENDING[path].content or "{}")
    if not path.exists():
        return {}
    try:
        return settings_in(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def why_not(path: Path) -> str:
    """Why nothing can be put into a settings file, or taken out of it."""
    try:
        path.read_text(encoding="utf-8")
    except UnicodeDecodeError:  # what Windows PowerShell writes with > and Set-Content
        return say(f"{path} is not saved as UTF-8; save it as UTF-8, then run this again", f"{path}은(는) UTF-8로 저장된 파일이 아닙니다. UTF-8로 저장한 다음 다시 실행하세요")
    except OSError as err:
        return say(f"{path} cannot be read ({err.strerror})", f"{path}을(를) 읽을 수 없습니다({err.strerror})")
    return say(f"{path} is not valid JSON; fix it, then run this again", f"{path}은(는) 올바른 JSON이 아닙니다. 고친 다음 다시 실행하세요")


def _has_comments(path: Path) -> bool:
    try:
        json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError:
        return True
    return False


_OURS = lazy(r"""(?:pah_entry\.py|(?<![\w-])pah(?:\.exe|[\\/]{1,2}entry\.py)?)["']?(?:\s+|,\s*["'])hook(?:\s+|["'],\s*["'])(?:pre|post|session-start)(?![\w-])""", re.I)


def _is_ours(obj) -> bool:
    """Is this hook entry the guard's? Told by the command it runs: a word in a path or a comment does not make it so."""
    return any(_OURS.search(cmd) for _, cmd in walk_commands(obj)) or any(
        isinstance(v, str) and _OURS.search(v) for v in (obj.values() if isinstance(obj, dict) else ()))


def _own_file(plan: Plan, path: Path, content: str, summary: str) -> None:
    """A file that belongs to the guard alone: written when it is missing, and again when it no longer says what it should."""
    plan.files.append(path)
    try:
        now = path.read_bytes().decode("utf-8", "replace").replace("\r\n", "\n") if path.exists() else None
    except OSError:
        now = ""
    if now == content:
        plan.skipped.append(f"{path}: already installed")
    else:
        plan.changes.append(Change(path, content, summary + (say(" (in place of a file that is not this version's hook)", " (이 버전의 훅이 아닌 파일을 대신함)") if now is not None else ""), now is None))


def _merge_json(plan: Plan, path: Path, mutate, summary: str) -> None:
    plan.files.append(path)
    data = _load_json(path)
    if data is None:
        plan.unread.append(why_not(path))
        return
    before = json.dumps(data, sort_keys=True)
    mutate(data)
    if json.dumps(data, sort_keys=True) == before:
        plan.skipped.append(f"{path}: already installed")
        return
    content = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if path in _PENDING:  # fold into the earlier change to the same file
        earlier = _PENDING[path]
        earlier.content, earlier.summary = content, f"{earlier.summary}; {summary}"
        return
    change = Change(path, content, summary, not path.exists())
    _PENDING[path] = change
    plan.changes.append(change)
    if path.exists() and _has_comments(path):
        from .screen import at_home

        plan.notes.append(say(f"The comments in {at_home(path)} are not kept. The copy that is made of it still has them.", f"{at_home(path)}의 주석은 남지 않습니다. 미리 만들어 두는 사본에는 그대로 있습니다."))


def without_ours(entries: list) -> list:
    """The hooks of one event without the guard's. An entry that starts something of the user's as well keeps that."""
    out = []
    for entry in entries:
        if not (isinstance(entry, dict) and _is_ours(entry)):
            out.append(entry)
        elif rest := [h for h in (entry.get("hooks") if isinstance(entry.get("hooks"), list) else ()) if not (isinstance(h, dict) and _is_ours(h))]:
            out.append({**entry, "hooks": rest})
    return out


def _append_event(container: dict, event: str, entry: dict) -> None:
    """One entry of the guard's, where its first one stood: with this version's matcher and command, and no second one beside it."""
    entries = container.setdefault(event, [])
    at = next((i for i, e in enumerate(entries) if isinstance(e, dict) and _is_ours(e)), len(entries))
    container[event] = [*without_ours(entries[:at]), entry, *without_ours(entries[at:])]


# -------------------------------------------------------------------------------------------- per agent


def plan_claude(plan: Plan, home: Path) -> None:
    path = home / ".claude" / "settings.json"
    cmd = {e: hook_command("claude-code", e, "posix") for e in ("pre", "post", "session-start")}

    def mutate(data: dict) -> None:
        hooks = data.setdefault("hooks", {})
        _append_event(hooks, "PreToolUse", {"matcher": "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|WebFetch|WebSearch|mcp__.*",
                                            "hooks": [{"type": "command", "command": cmd["pre"], "timeout": 60}]})
        _append_event(hooks, "PostToolUse", {"matcher": "Bash|PowerShell|Read|WebFetch|WebSearch|Grep|Write|Edit|MultiEdit|mcp__.*",
                                             "hooks": [{"type": "command", "command": cmd["post"], "timeout": 120}]})
        _append_event(hooks, "SessionStart", {"hooks": [{"type": "command", "command": cmd["session-start"], "timeout": 60}]})

    _merge_json(plan, path, mutate, say("PreToolUse, PostToolUse and SessionStart hooks", "PreToolUse, PostToolUse, SessionStart 훅"))
    plan.notes.append(say("Or install the plugin instead: /plugin marketplace add ji-hun-git/agent-white-hat, then /plugin install personal-anti-hack.",
                          "대신 플러그인으로 설치할 수도 있습니다: /plugin marketplace add ji-hun-git/agent-white-hat, 그다음 /plugin install personal-anti-hack."))


def plan_codex(plan: Plan, home: Path) -> None:
    base = Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else home / ".codex"
    entry = {"matcher": "^(Bash|apply_patch|unified_exec|exec_command|write_stdin|mcp__.*)$",
             "hooks": [{"type": "command", "command": hook_command("codex", shell="posix"),
                        "commandWindows": hook_command("codex", shell="windows"), "timeout": 60, "statusMessage": "agent-white-hat check"}]}
    post = {"matcher": ".*", "hooks": [{"type": "command", "command": hook_command("codex", "post", "posix"),
                                        "commandWindows": hook_command("codex", "post", "windows"), "timeout": 60,
                                        "statusMessage": "agent-white-hat output check"}]}

    def mutate(d: dict) -> None:
        _append_event(d.setdefault("hooks", {}), "PreToolUse", entry)
        _append_event(d["hooks"], "PostToolUse", post)

    _merge_json(plan, base / "hooks.json", mutate,
                say("PreToolUse hook for shell commands, patches and MCP tools; PostToolUse hook that checks what tools return",
                    "셸 명령, 패치, MCP 도구 앞의 PreToolUse 훅, 도구가 돌려준 것을 확인하는 PostToolUse 훅"))
    plan.notes.append(say("Codex runs a new hook only after you approve it: start Codex and open /hooks once. Codex hooks cannot ask, so anything agent-white-hat would ask about is blocked with the reason.",
                          "Codex는 새 훅을 승인한 뒤에만 실행합니다. Codex를 켜고 /hooks를 한 번 여세요. Codex 훅은 물어볼 수 없어서, 물어볼 일은 이유와 함께 막습니다."))


def plan_gemini(plan: Plan, home: Path) -> None:
    entry = {"matcher": "run_shell_command|write_file|replace|read_file|read_many_files|web_fetch|google_web_search|grep_search|search_file_content|mcp_.*",
             "hooks": [{"name": MARK, "type": "command", "command": hook_command("gemini"), "timeout": 60000}]}
    after = {"matcher": ".*", "hooks": [{"name": MARK, "type": "command", "command": hook_command("gemini", "post"),
                                         "timeout": 60000}]}

    def mutate(d: dict) -> None:
        _append_event(d.setdefault("hooks", {}), "BeforeTool", entry)
        _append_event(d["hooks"], "AfterTool", after)

    _merge_json(plan, home / ".gemini" / "settings.json", mutate, say("BeforeTool hook; AfterTool hook that checks what tools return", "BeforeTool 훅, 도구가 돌려준 것을 확인하는 AfterTool 훅"))
    plan.notes.append(say("Gemini CLI hooks cannot ask; anything agent-white-hat would ask about is blocked with the reason.", "Gemini CLI 훅은 물어볼 수 없어서, 물어볼 일은 이유와 함께 막습니다."))


def plan_antigravity(plan: Plan, home: Path) -> None:
    # Every tool: Antigravity has renamed its file tools once (write_to_file became write_file, view_file read_file), and a list of
    # names would have stopped matching them without a word.
    entry = {"matcher": "*", "hooks": [{"type": "command", "command": hook_command("antigravity", shell="cmd"), "timeout": 60}]}

    def mutate(data: dict) -> None:
        data[MARK] = {"PreToolUse": [entry]}

    _merge_json(plan, home / ".gemini" / "config" / "hooks.json", mutate, say("PreToolUse hook", "PreToolUse 훅"))


def plan_cursor(plan: Plan, home: Path) -> None:
    cmd = hook_command("cursor")

    def mutate(data: dict) -> None:
        data.setdefault("version", 1)
        hooks = data.setdefault("hooks", {})
        # failClosed: without it Cursor runs the step when the hook crashes or cannot start.
        _append_event(hooks, "beforeShellExecution", {"command": cmd, "timeout": 60, "failClosed": True})
        _append_event(hooks, "beforeMCPExecution", {"command": cmd, "timeout": 60, "failClosed": True})
        _append_event(hooks, "preToolUse", {"command": cmd, "matcher": "Write|Delete|Read|Grep", "timeout": 60, "failClosed": True})
        _append_event(hooks, "postToolUse", {"command": hook_command("cursor", "post"), "timeout": 60})

    _merge_json(plan, home / ".cursor" / "hooks.json", mutate, say("beforeShellExecution, beforeMCPExecution, preToolUse and postToolUse hooks", "beforeShellExecution, beforeMCPExecution, preToolUse, postToolUse 훅"))
    plan.notes.append(say("Cursor cannot ask from its preToolUse hook, so for file edits and reads the guard's questions become blocks; for shell commands and MCP tools it asks.",
                          "Cursor의 preToolUse 훅은 물어볼 수 없어서, 파일을 고치거나 읽을 때 물어볼 일은 막습니다. 셸 명령과 MCP 도구에서는 물어봅니다."))
    plan.notes.append(say("Cursor also runs Claude Code hooks from ~/.claude/settings.json; if both are installed, each command is checked twice (same result).",
                          "Cursor는 ~/.claude/settings.json의 Claude Code 훅도 실행합니다. 둘 다 설치하면 명령을 두 번 확인합니다(결과는 같습니다)."))


def plan_copilot(plan: Plan, home: Path) -> None:
    base = Path(os.environ["COPILOT_HOME"]) if os.environ.get("COPILOT_HOME") else home / ".copilot"
    path = base / "hooks" / f"{MARK}.json"
    data = {"version": 1, "hooks": {"PreToolUse": [{"type": "command", "bash": hook_command("copilot", shell="posix"),
                                                    "powershell": hook_command("copilot", shell="windows"),
                                                    "timeoutSec": 60}],
                                    "PostToolUse": [{"type": "command", "bash": hook_command("copilot", "post", "posix"),
                                                     "powershell": hook_command("copilot", "post", "windows"),
                                                     "timeoutSec": 60}]}}
    _own_file(plan, path, json.dumps(data, indent=2) + "\n", say("PreToolUse and PostToolUse hooks (CLI and VS Code)", "PreToolUse, PostToolUse 훅 (CLI와 VS Code)"))


def _devin(home: Path) -> Path:
    if os.name == "nt" and os.environ.get("APPDATA") and not os.environ.get("PAH_INSTALL_HOME"):
        return Path(os.environ["APPDATA"]) / "devin"
    return home / ".config" / "devin"


def plan_devin(plan: Plan, home: Path) -> None:
    path = _devin(home) / "config.json"
    entry = {"matcher": "^(exec|write_to_process|write|edit|apply_patch|notebook_edit|read|notebook_read|grep|webfetch|mcp__.*)$",
             "hooks": [{"type": "command", "command": hook_command("devin"), "timeout": 60}]}
    _merge_json(plan, path, lambda d: _append_event(d.setdefault("hooks", {}), "PreToolUse", entry), say("PreToolUse hook", "PreToolUse 훅"))
    plan.notes.append(say("Devin hooks cannot ask; anything agent-white-hat would ask about is blocked with the reason.", "Devin 훅은 물어볼 수 없어서, 물어볼 일은 이유와 함께 막습니다."))


def plan_kiro(plan: Plan, home: Path) -> None:
    path = home / ".kiro" / "hooks" / f"{MARK}.json"
    data = {"version": "v1", "hooks": [{"name": MARK, "trigger": "PreToolUse",
                                        "action": {"type": "command", "command": hook_command("kiro")}, "timeout": 60}]}
    _own_file(plan, path, json.dumps(data, indent=2) + "\n", say("PreToolUse hook (Kiro CLI; the IDE reads project .kiro/hooks)", "PreToolUse 훅 (Kiro CLI, IDE는 프로젝트의 .kiro/hooks를 읽습니다)"))


def plan_cline(plan: Plan, home: Path) -> None:
    path = home / ".cline" / "hooks" / "PreToolUse.py"
    args = _base_args() + ["hook", "pre", "--agent", "cline"]
    script = ("#!/usr/bin/env python3\n"
              f"# {MARK}: Cline PreToolUse hook, written by `pah install cline`.\n"
              "import subprocess\nimport sys\n\n"
              f"sys.exit(subprocess.run({args!r}, input=sys.stdin.buffer.read()).returncode)\n")
    if path.exists() and MARK not in path.read_text(encoding="utf-8", errors="replace"):
        plan.skipped.append(f"{path}: " + say("a hook of your own is there; Cline runs one file per event, so move it first",
                                               "직접 만든 훅이 있습니다. Cline은 이벤트마다 파일 하나만 실행하므로 먼저 옮기세요"))
    else:
        _own_file(plan, path, script, say("PreToolUse hook script (Cline CLI)", "PreToolUse 훅 스크립트 (Cline CLI)"))
    plan.notes.append(say("The Cline VS Code extension reads hooks from ~/Documents/Cline/Hooks after you enable Hooks in its settings; copy the script there if you use the extension. "
                          "A Cline hook can only cancel the whole task, so only clear blocks cancel; questions are blocked with the reason. Cline's current documentation "
                          "describes hooks as plugins inside Cline and no longer this file: check that a new version still runs it.",
                          "Cline의 VS Code 확장은 설정에서 Hooks를 켠 뒤에 ~/Documents/Cline/Hooks에서 훅을 읽습니다. 확장을 쓴다면 스크립트를 거기에 복사하세요. "
                          "Cline 훅은 작업 전체를 취소할 수만 있어서, 분명히 막아야 할 때만 취소하고 물어볼 일은 이유와 함께 막습니다. 지금의 Cline 문서는 훅을 이 파일이 아니라 "
                          "Cline 안의 플러그인으로 설명하므로, 새 버전에서도 실행되는지 확인하세요."))


PLANNERS = {"claude-code": plan_claude, "codex": plan_codex, "gemini": plan_gemini, "antigravity": plan_antigravity,
            "cursor": plan_cursor, "copilot": plan_copilot, "devin": plan_devin, "kiro": plan_kiro, "cline": plan_cline}
DETECT = {"claude-code": ".claude", "codex": ".codex", "gemini": ".gemini", "antigravity": ".gemini/config",
          "cursor": ".cursor", "copilot": ".copilot", "devin": ".config/devin", "kiro": ".kiro", "cline": ".cline"}


# ------------------------------------------------------------------------------------------------ skills


def plan_skills(plan: Plan, home: Path, targets: tuple[str, ...] = (".agents/skills", ".claude/skills")) -> None:
    if not SKILLS.is_dir():
        plan.notes.append(say("The skills ship with the repository, not with the Python package: clone https://github.com/ji-hun-git/agent-white-hat and run "
                              "`python -I pah_entry.py install --skills` from the clone.",
                              "스킬은 Python 패키지가 아니라 레포지토리에 들어 있습니다. https://github.com/ji-hun-git/agent-white-hat 을 클론하고 거기서 "
                              "`python -I pah_entry.py install --skills`를 실행하세요."))
        return
    note = (f"\n\n---\nInstalled by agent-white-hat from {ROOT}. If `pah` is not on PATH, run "
            f"`{posix_command()}` (macOS, Linux, Git Bash) or `{windows_command()}` (PowerShell) in its place.\n")
    for target in targets:
        for skill in sorted(p for p in SKILLS.iterdir() if (p / "SKILL.md").is_file()):
            dest = home / target / skill.name
            if dest.exists() and not (dest / f".{MARK}").exists():
                plan.skipped.append(f"{dest}: " + say("a different skill with this name exists; left alone", "같은 이름의 다른 스킬이 있어서 그대로 두었습니다"))
                continue
            for src in sorted(skill.rglob("*")):
                if src.is_file():
                    text = src.read_text(encoding="utf-8")
                    if src.name == "SKILL.md":
                        text = text.rstrip("\n") + note
                    out = dest / src.relative_to(skill)
                    if not out.exists() or out.read_text(encoding="utf-8", errors="replace") != text:
                        plan.changes.append(Change(out, text, f"skill {skill.name}", not out.exists()))
            marker = dest / f".{MARK}"
            if not marker.exists():
                plan.changes.append(Change(marker, "installed by personal-anti-hack\n", f"skill {skill.name}", True))


# --------------------------------------------------------------------------------------------- MCP server


def plan_mcp(plan: Plan, agent: str, home: Path) -> None:
    args = _base_args()
    server = {"command": args[0], "args": args[1:] + ["mcp"]}
    json_targets = {"gemini": (home / ".gemini" / "settings.json", "mcpServers", server),
                    "antigravity": (home / ".gemini" / "config" / "mcp_config.json", "mcpServers", server),
                    "cursor": (home / ".cursor" / "mcp.json", "mcpServers", {"type": "stdio", **server}),
                    "copilot": (home / ".copilot" / "mcp-config.json", "mcpServers", {"type": "local", **server, "tools": ["*"]}),
                    "devin": (_devin(home) / "mcp_config.json", "mcpServers", server),
                    "kiro": (home / ".kiro" / "settings" / "mcp.json", "mcpServers", server)}
    if agent in json_targets:
        path, key, value = json_targets[agent]

        def mutate(data: dict) -> None:
            servers = data.setdefault(key, {})
            if MARK not in servers:
                servers[MARK] = value

        _merge_json(plan, path, mutate, "MCP server (scan_path, check_command, checkup, watch_check)")
    elif agent == "codex":
        base = Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else home / ".codex"
        path = base / "config.toml"
        try:
            text = path.read_text(encoding="utf-8") if path.exists() else ""
        except (OSError, ValueError):
            plan.unread.append(why_not(path))
            return
        if f"[mcp_servers.{MARK}]" in text:
            plan.skipped.append(f"{path}: MCP server already configured")
        else:
            toml_args = ", ".join(f"'{a}'" for a in server["args"])
            block = f"\n[mcp_servers.{MARK}]\ncommand = '{server['command']}'\nargs = [{toml_args}]\n"
            plan.changes.append(Change(path, text.rstrip("\n") + "\n" + block, "MCP server", not path.exists()))
    elif agent == "claude-code":
        cmd = " ".join(f'"{a}"' if " " in a else a for a in [server["command"], *server["args"]])
        plan.notes.append(say("Add the MCP server with Claude Code's own command:", "MCP 서버는 Claude Code의 명령으로 추가하세요:") + f" claude mcp add --scope user {MARK} -- {cmd}")
    else:
        plan.notes.append(say(f"Add the MCP server in {agent}'s MCP settings: command {server['command']}, arguments {' '.join(server['args'])}",
                              f"{agent}의 MCP 설정에 서버를 추가하세요: 명령 {server['command']}, 인자 {' '.join(server['args'])}"))


# ---------------------------------------------------------------------------------------------- apply


def build(agents: list[str], skills: bool, mcp: bool, hooks: bool = True) -> list[Plan]:
    home = _home()
    _PENDING.clear()
    plans = []
    for agent in agents:
        plan = Plan(agent)
        if hooks:
            PLANNERS[agent](plan, home)
        if mcp:
            plan_mcp(plan, agent, home)
        plans.append(plan)
    if skills:
        plan = Plan("skills")
        plan_skills(plan, home)
        plans.append(plan)
    return plans


_PROGRAMS = lazy(r"""(?:^|(?<=[\s\[&,]))(?:"([^"\n]{3,400})"|'([^'\n]{3,400})'|([^\s"',\[\]]{3,400}))""")


def _reach(data) -> set[tuple]:
    """What the guard's entries in one file cover: (event, tools, whether a failure stops the step), without the command they run."""
    out: set[tuple] = set()

    def walk(key: str, obj) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(k, v)
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict) and _is_ours(item):
                    out.add((item.get("trigger") or key, str(item.get("matcher") or ""), bool(item.get("failClosed"))))

    walk("", data)
    return out


def _gone(text: str) -> str:
    """The interpreter or program that a hook of the guard starts and that is not there any more."""
    for m in list(_PROGRAMS.finditer(text.replace("\\\\", "\\")))[:400]:
        p = next(g for g in m.groups() if g)
        if re.search(r"(?:pah_entry\.py|[\\/]pah(?:\.exe|[\\/]entry\.py)?|[\\/]python[\w.]*|[\\/]pyw?\.exe)$", p, re.I) and re.match(r"[A-Za-z]:[\\/]|/", p) and not re.match(r"/[a-z]/", p) and not Path(p).exists():
            return p
    return ""


_WITH_PACKAGES = lazy(r"(?<![\w-])-I[\"',\s]{1,6}(?!-S\b)[^\n]{0,400}?pah_entry\.py")  # how hooks were written up to 0.8.0


def worn_hooks() -> list[tuple[str, str, Path, str]]:
    """(severity, agent, file, what is wrong) for each hook of the guard that is installed and does not do what this version's would.
    An agent says nothing about either: a hook that cannot start is skipped, and a tool the matcher does not name is never shown to it."""
    home, out = _home(), []
    for agent, planner in PLANNERS.items():
        _PENDING.clear()
        plan = Plan(agent)
        try:
            planner(plan, home)
            files = [c for c in plan.changes if not c.created]
            for path in {*(c.path for c in files), *(Path(s.rsplit(": ", 1)[0]) for s in plan.skipped if s.endswith(": already installed"))}:
                text = path.read_text(encoding="utf-8", errors="replace")
                now = load_jsonc(text) if path.suffix == ".json" else None
                lines = [text] if now is None else [s for s in [cmd for _, cmd in walk_commands(now)] + _strings(now) if _OURS.search(s)]
                if not lines or now is None and MARK not in text:
                    continue
                missing = next(filter(None, map(_gone, lines)), "")
                if missing:
                    out.append(("high", agent, path, f"the guard's hook starts {missing}, which is not there: {agent} works without the guard. Run `pah install {agent} --yes`"))
                    continue
                change = next((c for c in files if c.path == path), None)
                if change is None:
                    continue
                have, want = (_reach(now), _reach(json.loads(change.content))) if now is not None else (set(), set())
                lost = sorted({e for e, _, _ in want - have})
                if not lost and any(map(_WITH_PACKAGES.search, lines)):
                    out.append(("low", agent, path, "the guard's hook was written by an earlier version: it starts Python together with what packages left in site-packages, and a .pth file there "
                                                    f"runs before the guard does. Run `pah install {agent} --yes`"))
                if lost:
                    out.append(("medium" if any(re.match(r"(?i)pre|before", e) for e in lost) else "low", agent, path,
                                f"the guard's hook was written by another version and does not see everything this one checks ({', '.join(lost)}). Run `pah install {agent} --yes`"))
        except (OSError, ValueError, RecursionError):
            continue
    _PENDING.clear()
    return out


def own_commands() -> set[str]:
    """Every hook command this copy writes, or wrote before hooks started without site-packages, word for word. One word more or another folder,
    and it is not the guard's own."""
    now = {hook_command(agent, event, shell) for agent in AGENT_NAMES for event in ("pre", "post", "session-start") for shell in ("auto", "posix", "cmd")}
    return now | {command.replace(" -I -S ", " -I ", 1) for command in now} | {command.replace("pah.exe", "pah.EXE", 1) for command in now}


def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    return [s for v in (obj.values() if isinstance(obj, dict) else obj if isinstance(obj, list) else ()) for s in _strings(v)]


def guarded() -> dict[str, str]:
    """For each agent found on this computer: is the guard "on", "old" (the hook of another version), "broken" (it cannot start) or "off"? "unread": its settings cannot be read, so nobody knows."""
    home, out = _home(), {}
    broken = {agent for severity, agent, _, _ in worn_hooks() if severity == "high"}
    for plan in build(detected(), skills=False, mcp=False):
        there = [c.path.read_text(encoding="utf-8", errors="replace") for c in plan.changes if c.path.is_file()]
        on = "unread" if plan.unread else "on" if not plan.changes else "old" if any(_OURS.search(text) for text in there) else "off"
        out[plan.agent] = "broken" if plan.agent in broken else on
    if out.get("claude-code") == "off":  # the plugin brings its own hooks; the settings only say that it is on
        plugins = (_load_json(home / ".claude" / "settings.json") or {}).get("enabledPlugins")
        if isinstance(plugins, dict) and any(str(name).startswith(MARK + "@") and on for name, on in plugins.items()):
            out["claude-code"] = "on"
    return out


def detected() -> list[str]:
    home = _home()
    return [a for a, rel in DETECT.items() if (home / rel).exists()]


def _told(plan: Plan, look, verbose: bool) -> list[str]:
    """What a plan would do, for a person: the files of a skill are one thing, a settings file is one line."""
    from .screen import at_home
    from .start import NAMES

    out = look.flow([("strong", NAMES.get(plan.agent, say("Skills", "스킬") if plan.agent == "skills" else at_home(plan.agent)))])
    named = str(plan.agent)  # the gate's plans are named after the file they change
    folders: dict[Path, list[Change]] = {}
    for c in plan.changes:
        folders.setdefault(next((p.parent for p in c.path.parents if p.parent.name == "skills"), c.path), []).append(c)
    for place, some in folders.items():
        if verbose or len(some) == 1:
            for c in some:
                word = say("deleted", "지움") if c.content is None else say("new", "새 파일") if c.created else say("changed", "바뀜")
                out += look.flow([("", "" if str(c.path) == named else at_home(c.path)), ("quiet", f"{word}: {c.summary}" if c.summary else word)], "  ", "      ")
        else:
            names = list(dict.fromkeys(c.summary.removeprefix("skill ") for c in some))
            word = say("deleted: ", "지움: ") if all(c.content is None for c in some) else ""
            out += look.flow([("", at_home(place)), ("quiet", word + say(f"{len(names)} skills: ", f"스킬 {len(names)}개: ") + ", ".join(names))], "  ", "      ")
    there = [s for s in plan.skipped if s.endswith(("already installed", "already configured"))]
    if there and not plan.changes:
        out += look.flow([("quiet", say("already there", "이미 되어 있습니다"))], "  ")
    for item in [*plan.unread, *plan.skipped]:
        if verbose or item not in there:
            out += look.flow(at_home(item).replace("MCP server already configured", say("MCP server already configured", "MCP 서버가 이미 설정되어 있습니다"))
                             .replace("already installed", say("already installed", "이미 설치되어 있습니다")), "  - ", "    ")
    for note in plan.notes:
        out += look.flow([("quiet", note)], "  ", "  ")
    return out


def show(plans: list[Plan], look, verbose: bool = False) -> bool:
    """Shows the changes, and says whether there are any."""
    for n, plan in enumerate(plans):
        print("\n".join([*([""] if n else []), *_told(plan, look, verbose)]))
    print()
    if not any(plan.changes for plan in plans):
        print("\n".join(look.flow(say("Nothing to change.", "바꿀 것이 없습니다.") if not any(plan.unread for plan in plans) else
                                  say("Nothing was changed. First put right what is named above.", "바뀐 것이 없습니다. 위에 적은 파일을 먼저 고치세요."))))
        return False
    return True


def not_done(plans: list[Plan]) -> list[str]:
    """What comes last when a settings file could not be read or written: what was done elsewhere must not hide it."""
    from .screen import at_home
    from .start import NAMES

    left = list(dict.fromkeys(NAMES.get(plan.agent, at_home(plan.agent)) for plan in plans if plan.unread))
    return [*(why for plan in plans for why in plan.failed),
            *([say(f"Not done, because the settings cannot be read: {', '.join(left)}. The reason is above.", f"설정을 읽을 수 없어서 적용하지 못한 곳: {', '.join(left)}. 이유는 위에 있습니다.")] if left else [])]


def outcome(plans: list[Plan]) -> int:
    """The exit code: 1 when something is left as it was, so that a script which sets up a computer hears of it."""
    return 1 if any(plan.unread or plan.failed for plan in plans) else 0


def _says(data: dict | None) -> dict | None:
    """What settings say: a list of hooks or servers with nothing in it says nothing."""
    if data is None:
        return None
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        data = {**data, "hooks": {event: entries for event, entries in hooks.items() if entries != []}}
    return {k: v for k, v in data.items() if v or k not in ("hooks", "mcpServers")}


def as_it_was(path: Path, content: str) -> str | None:
    """The text that a settings file had before the guard came, with its own blanks, order and comments, when it is to say the same again."""
    if path.suffix != ".json" or not path.parent.is_dir():
        return None
    new = _says(json.loads(content))
    for copy in sorted((p for p in path.parent.iterdir() if p.name.startswith(f"{path.name}.pah-backup-")), reverse=True):  # the last one that fits
        try:
            text = copy.read_text(encoding="utf-8")
            if _says(settings_in(text)) == new:
                return text
        except (OSError, ValueError):
            continue
    return None


def _carry_out(change: Change, stamp: str, copied: set[Path]) -> None:
    if change.content is None:
        change.path.unlink(missing_ok=True)
        return
    change.path.parent.mkdir(parents=True, exist_ok=True)
    ends = "\n"
    if change.path.exists():
        with change.path.open("r+b"):  # it may be written at all: otherwise no copy is needed
            pass
        if change.path not in copied:  # once in a run, and never over the copy that another run made in the same second
            names = (change.path.with_name(f"{change.path.name}.pah-backup-{stamp}{again}") for again in ("", *(f"-{n}" for n in range(2, 99))))
            shutil.copy2(change.path, next(name for name in names if not name.exists()))
            copied.add(change.path)
        ends = "\r\n" if b"\r\n" in change.path.read_bytes() else ends  # as the file has them
    was = as_it_was(change.path, change.content)
    change.path.write_text(change.content if was is None else was, encoding="utf-8", newline=ends)
    if change.path.name == "PreToolUse.py" and os.name != "nt":
        change.path.chmod(0o755)


def carry_out(plans: list[Plan]) -> bool:
    """Makes the changes, with a copy of each file as it was. A file that goes away held nothing but the guard's own, and leaves none. What cannot be written, such as
    settings that a program for dotfiles keeps read-only, leaves the plan and is told at the end. Says whether anything was done."""
    from .screen import at_home

    stamp = time.strftime("%Y%m%d-%H%M%S")
    copied: set[Path] = set()
    for plan in plans:
        for change in list(plan.changes):
            try:
                _carry_out(change, stamp, copied)
            except OSError as err:
                plan.changes.remove(change)
                plan.failed.append(say(f"Not done, because {at_home(change.path)} cannot be written: {err.strerror}.", f"{at_home(change.path)}을(를) 쓸 수 없어서 적용하지 못했습니다: {err.strerror}."))
    return any(plan.changes for plan in plans)


def write(plans: list[Plan], look) -> None:
    done = carry_out(plans)
    print("\n".join([*(look.flow(say("Done. Restart the agents that are running.", "적용했습니다. 실행 중인 에이전트는 다시 시작하세요.")) if done else []),
                     *(look.flow([("", say("Then remember these settings, so that you hear of later changes:", "그런 다음 이 설정을 기억해 두면 나중에 바뀔 때 알려 드립니다:")), ("strong", "pah watch accept")]) if done else []),
                     *(row for line in not_done(plans) for row in look.flow([("high", line)]))]))


def apply(plans: list[Plan], really: bool, look=None, verbose: bool = False) -> int:
    """Shows the changes and, with `really`, makes them."""
    from .screen import Look

    look = look or Look()
    if show(plans, look, verbose) and really:
        write(plans, look)
    return outcome(plans)


def install_claude_code(dry_run: bool = True) -> int:
    """Kept for callers of the first version."""
    return apply(build(["claude-code"], skills=False, mcp=False), not dry_run)
