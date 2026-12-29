"""`pah uninstall` takes out what `pah install`, `pah gate install` and `pah protect --install` put into this computer's settings.

Settings that still name a program which is gone are worse than none: most agents skip a hook that cannot start and say nothing, Cursor stops
every step (failClosed), and an MCP server behind the gate no longer starts at all. So this comes before `pip uninstall`. It takes out what the
guard wrote, told by the command an entry runs, and leaves the rest of each file as it is.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import gatesetup
from .guard import HOME
from .install import _PENDING, AGENT_NAMES, ENTRY, MARK, PLANNERS, SKILLS, Change, Plan, _home, _is_ours, _load_json, _merge_json, as_it_was, why_not, without_ours
from .lang import say
from .screen import at_home

# The table, and tables below it. A comment or an empty line behind it belongs to what follows.
_CODEX_SERVER = re.compile(rf"""\n?^\[mcp_servers\.["']?{re.escape(MARK)}["']?(?:\.[^\]\n]*)?\][^\n]*\n?(?:(?![\[#]|[ \t]*$).+(?:\n|\Z))*""", re.M)
_PROFILES = (".bashrc", ".bash_profile", ".zshrc", ".config/fish/completions/pah.fish", "Documents/*PowerShell/Microsoft.PowerShell_profile.ps1",
             "OneDrive*/*/*PowerShell/Microsoft.PowerShell_profile.ps1")


def _files_of(agent: str, home: Path) -> list[Path]:
    """Where the hooks of one agent are written, whether they are there or not."""
    _PENDING.clear()
    plan = Plan(agent)
    PLANNERS[agent](plan, home)
    _PENDING.clear()
    return plan.files


def _hooks_out(data: dict) -> None:
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event in [e for e, entries in hooks.items() if isinstance(entries, list) and without_ours(entries) != entries]:
            hooks[event] = without_ours(hooks[event])
            if not hooks[event]:
                del hooks[event]
            if not hooks:
                del data["hooks"]
    if isinstance(data.get(MARK), dict) and _is_ours(data[MARK]):  # Antigravity names a group of hooks
        del data[MARK]


def _servers_out(data: dict) -> None:
    for servers in gatesetup._lists(data):
        for name in [n for n, spec in servers.items() if isinstance(spec, dict) and gatesetup._own(spec)]:
            del servers[name]
    if data.get("mcpServers") == {}:
        del data["mcpServers"]


def _taken_out(plan: Plan, path: Path, mutate, summary: str) -> None:
    """One settings file without what the guard put there. When it said nothing else, the file goes as well, but not a link to where somebody keeps it."""
    if not path.is_file():
        return
    _merge_json(plan, path, mutate, summary)
    plan.skipped = [s for s in plan.skipped if not s.endswith(": already installed")]
    change = _PENDING.get(path)
    if change and not json.loads(change.content or "{}").keys() - {"version"} and not path.is_symlink() and as_it_was(path, change.content or "{}") is None:
        change.content, change.summary = None, say("nothing else was in it", "다른 내용이 없던 파일")


def _skills_out(home: Path) -> Plan:
    plan = Plan("skills")
    for folder in sorted(marker.parent for target in (".agents/skills", ".claude/skills") for marker in (home / target).glob(f"*/.{MARK}")):
        ours, there = SKILLS / folder.name, [p for p in folder.rglob("*") if p.is_file()]
        mine = [p for p in there if p.name == f".{MARK}" or ".pah-backup-" in p.name or (ours / p.relative_to(folder)).is_file()] if (ours / "SKILL.md").is_file() else []
        plan.changes += [Change(p, None, f"skill {folder.name}") for p in mine]
        if len(mine) < len(there):  # files of the user's, or a skill of another version
            plan.notes.append(say(f"{at_home(folder)} holds files this version did not put there. Delete the folder yourself if you do not need them.",
                                  f"{at_home(folder)}에는 이 버전이 넣지 않은 파일이 있습니다. 필요 없으면 폴더를 직접 지우세요."))
    return plan


def _holding(home: Path, places: tuple[str, ...], text: str) -> list[Path]:
    """The files at these places that say this."""
    out = []
    for path in (p for place in places for p in home.glob(place)):
        try:
            if path.is_file() and text in path.read_text(encoding="utf-8", errors="replace"):
                out.append(path)
        except OSError:
            continue
    return out


def _of_agent(agent: str, files: list[Path], home: Path) -> Plan:
    plan = Plan(agent)
    for path in files:
        if path.stem != MARK and path.suffix != ".py":
            _taken_out(plan, path, _hooks_out, say("the guard's hooks taken out", "가드의 훅을 뺌"))
        elif path.is_file():  # one that the guard wrote as a whole
            plan.changes.append(Change(path, None, say("the guard's own file", "가드가 만든 파일")))
    if agent == "claude-code":
        enabled = (_load_json(home / ".claude" / "settings.json") or {}).get("enabledPlugins")
        for name in [n for n, on in (enabled if isinstance(enabled, dict) else {}).items() if on and str(n).startswith(MARK + "@")]:
            plan.notes.append(say(f"The plugin takes itself out, inside Claude Code: /plugin uninstall {name}", f"플러그인은 Claude Code 안에서 지웁니다: /plugin uninstall {name}"))
    if agent == "cline":
        for path in _holding(home, ("Documents/Cline/Hooks/PreToolUse*",), MARK):
            plan.notes.append(say(f"A copy of the guard's hook for the VS Code extension is left. Delete it: {at_home(path)}", f"VS Code 확장에 쓰려고 복사한 가드의 훅이 남아 있습니다. 이 파일을 지우세요: {at_home(path)}"))
    return plan


def _servers(home: Path) -> list[Plan]:
    """The guard's own MCP server, wherever it is registered. Up to 0.8.0 it was written for Devin where Devin on Windows does not look."""
    out = []
    for path in dict.fromkeys([*gatesetup._files(), home / ".config" / "devin" / "mcp_config.json"]):
        plan = Plan(str(path))
        _taken_out(plan, path, _servers_out, say("the guard's MCP server taken out", "가드의 MCP 서버를 뺌"))
        if plan.changes and path.name == ".claude.json":
            plan.notes.append(say("Close Claude Code first: it writes this file itself while it runs.", "먼저 Claude Code를 닫으세요. 실행되는 동안 이 파일을 스스로 씁니다."))
        out.append(plan)
    codex = (Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else home / ".codex") / "config.toml"
    try:
        text = codex.read_text(encoding="utf-8") if codex.is_file() else ""
    except (OSError, ValueError):
        text = ""
        out.append(Plan(str(codex), unread=[why_not(codex)]))
    if (left := _CODEX_SERVER.sub("", text)) != text:
        out.append(Plan(str(codex), [Change(codex, left.rstrip("\n") + "\n", say("the guard's MCP server taken out", "가드의 MCP 서버를 뺌")) if left.strip() or codex.is_symlink() else
                                     Change(codex, None, say("nothing else was in it", "다른 내용이 없던 파일"))]))
    return out


def plans(agents: list[str] | None = None) -> list[Plan]:
    """The changes that take the guard out of these agents, or out of everything on this computer."""
    home, some = _home(), agents or list(AGENT_NAMES)
    files = {agent: _files_of(agent, home) for agent in some}
    out = [] if agents else [p for p in gatesetup.plan(undo=True) if p.changes]  # first: the plans below may change the same files once more
    out += [_of_agent(agent, files[agent], home) for agent in some]
    if not agents:
        told = {why for plan in out for why in plan.unread}  # one file may hold the hooks and the servers of an agent
        for plan in (more := _servers(home)):
            plan.unread = [why for why in plan.unread if why not in told]
        out += [*more, _skills_out(home)]
        if said := _holding(home, _PROFILES, "pah completion --words"):
            out.append(Plan(say("Tab key", "Tab 키"), notes=[say(f"The lines for the Tab key that you added yourself are left. They do nothing without the program: {', '.join(map(at_home, said))}",
                                                                f"직접 넣은 Tab 키 설정은 남습니다. 프로그램이 없으면 아무 일도 하지 않습니다: {', '.join(map(at_home, said))}")]))
    _PENDING.clear()
    return [p for p in out if p.changes or p.notes or p.skipped or p.unread]


def clear_folders(some: list[Plan]) -> None:
    """The folders that are empty now that the guard's files are gone, up to the home folder."""
    home = _home()
    for path in [c.path for plan in some for c in plan.changes if c.content is None]:
        for folder in path.parents:
            try:
                if home not in folder.parents or next(folder.iterdir(), None):
                    break
                folder.rmdir()
            except FileNotFoundError:
                continue
            except OSError:
                break


def last_steps() -> list[tuple[str, str]]:
    """What removes the program itself, which it cannot do while it runs, and what is left then."""
    from .session import _counters

    here = Path(__file__).resolve().as_posix()
    if "/plugins/" in here:
        out = [(say("To remove the program itself, inside Claude Code:", "프로그램 자체를 지우려면 Claude Code 안에서:"), f"/plugin uninstall {MARK}")]
    elif ENTRY.exists():
        out = [(say("The program itself is this folder. Delete it if you no longer need it:", "프로그램 자체는 이 폴더입니다. 더 필요 없으면 지우세요:"), at_home(ENTRY.parent))]
    else:
        out = [(say("To remove the program itself:", "프로그램 자체를 지우려면:"), ("pipx" if "/pipx/" in here else "uv tool" if "/uv/tools/" in here else "pip") + " uninstall agent-white-hat")]
    kept = [f for f in dict.fromkeys((HOME, _counters().parent)) if f.is_dir() and HOME not in f.parents]
    if kept:
        out.append((say("Its records and what is in quarantine stay until you delete:", "기록과 격리한 파일은 남습니다. 필요 없으면 지우세요:"), ", ".join(map(at_home, kept))))
    return out
