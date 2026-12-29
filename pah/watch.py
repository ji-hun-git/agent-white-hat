"""Watch AI-agent configuration for changes you did not make.

Worms and planted instruction files persist by editing agent settings: Shai-Hulud variants wrote
.claude/settings.json hooks, and a planted AGENTS.md made Codex rewrite its own machine-wide settings. `pah watch init`
records a baseline; `pah watch check` reports security-relevant differences (new hooks, MCP servers, API base URLs,
approval modes, startup entries); `pah watch accept` takes the current state as the new baseline.
Secret values are never stored, only hashes.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

from .configs import load_jsonc, load_toml, walk_commands
from .guard import HOME
from .lazyre import lazy
from .model import rank
from .ownsettings import of_data, of_lines, line_kind, other_names, weight
from .text import a_dict, a_list, decode_bytes

BASELINE = HOME / "baseline.json"
# bin/pah-hook remembers the interpreter it found in a one-line note and starts whatever that note names with every step the hook
# is told about. A program that ran once and rewrote the note has the guard's seat; nothing else in the guard looks at that file.
LAUNCHER = "the Python that the guard's hook launcher starts"
SECRET_KEY = lazy(r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)", re.I)
RC_LINE = lazy(r"curl|wget|iwr|irm|Invoke-|\beval\b|base64|\bsource\b|\balias\b|NODE_OPTIONS|_BASE_URL|PATH=|"
               r"export\s|\$env:|python\s+-c|node\s+-e|nohup|&\s*$|\.claude|\.codex|\.gemini|openclaw|LD_PRELOAD", re.I)


def locations() -> list[tuple[str, Path]]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    support = home / "Library" / "Application Support"
    if sys.platform == "win32":
        app_dirs = [appdata]
    elif sys.platform == "darwin":
        app_dirs = [support]
    else:
        app_dirs = [xdg]
    items = [
        ("Claude Code settings", home / ".claude" / "settings.json"),
        ("Claude Code local settings", home / ".claude" / "settings.local.json"),
        ("Claude Code state and MCP servers", home / ".claude.json"),
        ("Claude Code memory", home / ".claude" / "CLAUDE.md"),
        ("Codex config", home / ".codex" / "config.toml"),
        ("Codex instructions", home / ".codex" / "AGENTS.md"),
        ("Gemini CLI settings", home / ".gemini" / "settings.json"),
        ("Gemini CLI instructions", home / ".gemini" / "GEMINI.md"),
        ("Cursor MCP servers", home / ".cursor" / "mcp.json"),
        ("Cursor hooks", home / ".cursor" / "hooks.json"),
        ("Codex hooks", home / ".codex" / "hooks.json"),
        ("Antigravity hooks", home / ".gemini" / "config" / "hooks.json"),
        ("Antigravity MCP servers", home / ".gemini" / "config" / "mcp_config.json"),
        ("Copilot MCP servers", home / ".copilot" / "mcp-config.json"),
        ("Copilot settings", home / ".copilot" / "settings.json"),
        ("Devin config", (appdata if sys.platform == "win32" else xdg) / "devin" / "config.json"),
        ("Kiro MCP servers", home / ".kiro" / "settings" / "mcp.json"),
        ("Cline hook", home / ".cline" / "hooks" / "PreToolUse.py"),
        ("OpenClaw config", home / ".openclaw" / "openclaw.json"),
        ("Windsurf MCP servers", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("git config", home / ".gitconfig"),
        ("npm config", home / ".npmrc"),
        ("bash", home / ".bashrc"), ("bash profile", home / ".bash_profile"), ("profile", home / ".profile"),
        ("zsh", home / ".zshrc"), ("zsh profile", home / ".zprofile"), ("zsh env", home / ".zshenv"),
        ("PowerShell profile", home / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1"),
        ("Windows PowerShell profile", home / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1"),
    ]
    for base in app_dirs:
        items += [
            ("Claude Desktop config", base / "Claude" / "claude_desktop_config.json"),
            ("VS Code settings", base / "Code" / "User" / "settings.json"),
            ("VS Code MCP servers", base / "Code" / "User" / "mcp.json"),
            ("VS Code tasks", base / "Code" / "User" / "tasks.json"),
            ("Cursor settings", base / "Cursor" / "User" / "settings.json"),
            ("pip config", base / "pip" / ("pip.ini" if sys.platform == "win32" else "pip.conf")),
            ("uv config", base / "uv" / "uv.toml"),
        ]
    items += [("pip config (older place)", home / "pip" / "pip.ini" if sys.platform == "win32" else home / ".pip" / "pip.conf"),
              ("git config (XDG)", xdg / "git" / "config"), ("yarn config", home / ".yarnrc.yml"), ("ssh config", home / ".ssh" / "config"),
              (LAUNCHER, HOME / "python-path")]
    return items


def watched_dirs() -> list[tuple[str, Path]]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    return [
        ("Claude Code hooks", home / ".claude" / "hooks"), ("Claude Code agents", home / ".claude" / "agents"),
        ("Claude Code commands", home / ".claude" / "commands"), ("Claude Code skills", home / ".claude" / "skills"),
        ("Codex skills", home / ".codex" / "skills"), ("OpenClaw skills", home / ".openclaw" / "skills"),
        ("Shared agent skills", home / ".agents" / "skills"), ("Copilot hooks", home / ".copilot" / "hooks"),
        ("Kiro hooks", home / ".kiro" / "hooks"), ("Cline hooks", home / ".cline" / "hooks"),
        ("Gemini CLI skills", home / ".gemini" / "skills"),
        ("OpenClaw extensions", home / ".openclaw" / "extensions"),
        ("Windows Startup folder", appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"),
        ("macOS LaunchAgents", home / "Library" / "LaunchAgents"),
        ("Linux autostart", xdg / "autostart"), ("systemd user units", xdg / "systemd" / "user"),
    ]


def _redact_env(env: dict) -> dict:
    out = {}
    for k, v in env.items():
        v = str(v)
        out[k] = ("sha256:" + hashlib.sha256(v.encode()).hexdigest()[:12]) if SECRET_KEY.search(k) else v
    return out


def security_summary(path: Path, text: str) -> dict:
    """The parts of a config file that decide what runs and where traffic goes."""
    from .install import _OURS

    name = path.name.lower()
    summary: dict = {}
    if name == "python-path" and path.parent == HOME:
        return {"starts": (text.strip().splitlines() or [""])[0].strip()[:400]}
    kind = "git" if name == "config" and path.parent.name == "git" else line_kind(name)
    if _OURS.search(text.replace('\\"', '"')):
        summary["guard"] = True
    if name.endswith((".json", ".toml")):
        data = load_jsonc(text) if name.endswith(".json") else load_toml(text) or {}
        if data is None and text.strip():
            summary["unreadable"] = True
        if isinstance(data, dict):
            summary["commands"] = sorted({cmd for _, cmd in walk_commands(data)})
            summary["settings"] = of_data(data)
            summary["others"] = other_names(data)
            servers = [data.get("mcpServers"), data.get("servers"), data.get("mcp_servers")]
            servers += [a_dict(project).get("mcpServers") for project in a_dict(data.get("projects")).values()]  # ~/.claude.json keeps some per project
            summary["mcp_servers"] = sorted({str(n) for block in servers for n in a_dict(block)})
            if a_dict(data.get("env")):
                summary["env"] = _redact_env(data["env"])
    else:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", "//"))]
        if kind:
            summary["settings"] = of_lines(kind, text)
        elif name.endswith(".md"):
            summary["text"] = sorted({_hash(ln.encode("utf-8", "surrogatepass"))[:12] for ln in text.splitlines() if ln.strip()})[:20_000]
        else:
            summary["lines"] = sorted({ln[:300] for ln in lines if RC_LINE.search(ln)})[:400]
        if re.search("[\U000E0000-\U000E007F\u202a-\u202e\u2066-\u2069]", text):
            summary["hidden_characters"] = True
    return summary


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dir_listing(path: Path, limit: int = 5000) -> dict:
    """{relative path: hash} of a watched folder. A folder with more files than the limit says so instead of leaving the rest unsaid."""
    out: dict = {}
    for folder, below, names in os.walk(path):
        below.sort()
        below[:] = [d for d in below if d not in ("node_modules", ".git", "__pycache__") and len(Path(folder, d).relative_to(path).parts) <= 8]
        for name in sorted(names):
            p = Path(folder, name)
            if len(out) >= limit:
                out["(more files)"] = str(_count(path))
                return out
            try:
                with p.open("rb") as fh:
                    out[str(p.relative_to(path))] = _hash(fh.read(5_000_000)) + f":{p.stat().st_size}"
            except OSError:
                continue
    return out


def _count(path: Path) -> int:
    total = 0
    for _, _, names in os.walk(path):
        total += len(names)
        if total > 200_000:
            break
    return total


def _run_keys() -> dict:
    if sys.platform != "win32":
        return {}
    import winreg

    out = {}
    for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    out[f"HKCU\\{sub}\\{name}"] = str(value)[:500]
                    i += 1
        except OSError:
            continue
    return out


VERSION = 2  # 2: every setting that decides something, not a short list of them


def snapshot() -> dict:
    files = {}
    for label, path in locations():
        entry = {"label": label, "exists": path.is_file()}
        if entry["exists"]:
            try:
                data = path.read_bytes()[:20_000_000]
            except OSError:
                continue
            text = decode_bytes(data) or data.decode("utf-8", "replace")
            try:
                security = security_summary(path, text)
            except Exception as err:  # noqa: BLE001 - one odd file must not end the check of all the others
                security = {"unreadable": f"{err.__class__.__name__}"}
            entry.update(sha256=_hash(data), size=len(data), security=security)
        files[str(path)] = entry
    dirs = {str(path): {"label": label, "files": _dir_listing(path)} for label, path in watched_dirs()}
    return {"version": VERSION, "time": time.time(), "files": files, "dirs": dirs, "run_keys": _run_keys()}


def init() -> dict:
    snap = snapshot()
    HOME.mkdir(parents=True, exist_ok=True)
    BASELINE.write_text(json.dumps(snap, indent=1), encoding="utf-8", errors="surrogatepass")
    return snap


accept = init

_SHELL_RISK = lazy(r"curl|wget|iwr|irm|base64|eval|NODE_OPTIONS|LD_PRELOAD|_BASE_URL", re.I)


def _shown(value) -> str:
    return "nothing" if value is None else _cut(str(value))


def _cut(text: str, most: int = 160) -> str:
    """A long value without its middle: what a command does often stands at its end."""
    return text if len(text) <= most else text[:most * 5 // 8] + " ... " + text[-most * 3 // 8:]


def _own(commands: list[str]) -> set[str]:
    """Which of these commands are the guard's own hooks."""
    if not any("hook" in c for c in commands):
        return set()
    from .install import own_commands

    return own_commands() & set(commands)


def _own_file(folder: str, name: str, guard) -> bool:
    """A hook file that holds, letter for letter, what `pah install` of this copy writes for that agent. `guard` says which agents have it."""
    agent = {".copilot": "copilot", ".kiro": "kiro"}.get(Path(folder).parent.name)
    return bool(agent) and name == "personal-anti-hack.json" and guard().get(agent) == "on"


def _diff_summary(old: dict, new: dict, path: str = "") -> list[tuple[str, str]]:
    """(severity, words) for each difference between two summaries of one file."""
    changes: list[tuple[str, str]] = []
    if old.get("guard") and not new.get("guard"):
        changes.append(("high", "the guard's own hook is gone from this file: nothing is checked there any more"))
    if new.get("unreadable") and new.get("unreadable") != old.get("unreadable"):
        changes.append(("medium", "the file can no longer be read as settings"))
    if new.get("hidden_characters") and not old.get("hidden_characters"):
        changes.append(("high", "hidden characters were put into it"))
    if new.get("starts") != old.get("starts"):  # a first note is the launcher finding its Python; another program in its place is not
        changes.append(("high" if old.get("starts") else "medium", f"the guard's hook launcher now starts {_shown(new.get('starts'))} (it was "
                        f"{_shown(old.get('starts'))}): every step the hook checks is handed to that program"))
    for key in ("commands", "mcp_servers", "lines"):
        before, after = set(old.get(key) or []), set(new.get(key) or [])
        if added := sorted(after - before):
            if key == "commands" and (mine := _own(added)):
                changes.append(("info", "the guard's own hooks were added (pah install)"))
                added = [x for x in added if x not in mine]
        if added:
            words = "; ".join(_cut(str(x)) for x in added[:5])
            changes.append(("high" if key != "lines" or _SHELL_RISK.search(" ".join(added)) else "medium", f"{key} added: {words}"))
        if removed := sorted(before - after):
            changes.append(("low" if key != "commands" else "medium", f"{key} removed: " + "; ".join(_cut(str(x)) for x in removed[:5])))
    for key in ("env", "settings"):
        before_all, after_all = a_dict(old.get(key)), a_dict(new.get(key))
        for name in sorted(set(before_all) | set(after_all)):
            before, after = before_all.get(name), after_all.get(name)
            if before == after and (name in before_all) == (name in after_all):
                continue
            sev = "high" if key == "env" and after is not None else "low" if key == "env" else weight(name, before, after)
            if isinstance(before, list) or isinstance(after, list):
                was, now = (a_list(before) or [before] if before is not None else []), (a_list(after) or [after] if after is not None else [])
                added, removed = [v for v in now if v not in was], [v for v in was if v not in now]
                words = "; ".join(x for x in ("added " + ", ".join(map(_shown, added[:6])) if added else "", "removed " + ", ".join(map(_shown, removed[:6])) if removed else "") if x)
            else:
                words = f"{_shown(before)} -> {_shown(after)}"
            changes.append((sev, f"{key + '.' if key == 'env' else ''}{name}: {words or 'changed'}"))
    if "text" in new and set(new["text"]) - set(old.get("text") or []):
        changes.append(_orders(path, set(old.get("text") or [])))
    if not changes:
        others = [n for n in sorted(set(old.get("others") or {}) | set(new.get("others") or {})) if (old.get("others") or {}).get(n) != (new.get("others") or {}).get(n)]
        changes.append(("info", "content changed" + (": " + ", ".join(others[:8]) if others else " (no security-relevant field)")))
    once: dict[str, str] = {}
    for severity, words in changes:  # an address in "env" is a variable and a setting: told once, by the heavier of the two
        once[words] = max(severity, once.get(words, "info"), key=rank)
    return [(severity, words) for words, severity in once.items()]


def _orders(path: str, known: set) -> tuple[str, str]:
    """What the new lines of an instruction file that every agent reads tell the agent to do."""
    from .scan import scan_files

    try:
        data = Path(path).read_bytes()[:2_000_000]
        text = decode_bytes(data) or data.decode("utf-8", "replace")
        fresh = {i: ln for i, ln in enumerate(text.splitlines(), 1) if ln.strip() and _hash(ln.encode("utf-8", "surrogatepass"))[:12] not in known}
        found = [f for f in scan_files({Path(path).name: data}).findings if rank(f.severity) >= rank("medium") and (not f.line or f.line in fresh)]
    except (OSError, ValueError):
        return "medium", "the instructions every agent reads changed"
    if found:
        worst = max(found, key=lambda f: rank(f.severity))
        return "high", f"new instructions for every agent: {worst.message} ({fresh.get(worst.line, '')[:160]})"
    return "medium", "new instructions for every agent: " + " / ".join(ln.strip()[:120] for ln in list(fresh.values())[:3])


def compare(base: dict, now: dict) -> list[dict]:
    @functools.cache
    def guard() -> dict:
        from .install import guarded

        return guarded()

    out = []
    old_format = base.get("version", 1) < VERSION
    if old_format:
        out.append({"path": str(BASELINE), "label": "baseline", "severity": "info", "detail": "",
                    "change": "saved by an older version that kept fewer settings; run `pah watch check`, then `pah watch accept`, to cover all of them"})
    for path, entry in now["files"].items():
        old = base["files"].get(path)
        if old is None:  # a place this version watches and the baseline did not
            if old_format or not entry.get("exists"):
                continue
            if entry.get("label") == LAUNCHER:  # watched only after 0.8.0: that an older baseline has no line for it is not a change
                out.append({"path": path, "label": LAUNCHER, "severity": "info", "detail": "",
                            "change": f"not in your baseline yet ({_shown(a_dict(entry.get('security')).get('starts'))}); `pah watch accept` records it"})
                continue
            old = {"exists": False}
        if entry.get("sha256") == old.get("sha256") and entry.get("exists") == old.get("exists"):
            continue
        label = entry.get("label", path)
        before, after = a_dict(old.get("security")), a_dict(entry.get("security"))
        if not entry.get("exists"):
            gone = bool(before.get("guard"))
            deny = any(k.lower().endswith("permissions.deny") for k in a_dict(before.get("settings")))
            out.append({"path": path, "label": label, "change": "deleted" + (", and the guard's own hook with it: nothing is checked there any more" if gone else
                        ", and its list of forbidden steps with it" if deny else ""), "severity": "high" if gone or deny else "low", "detail": ""})
            continue
        if old_format:  # only what the older summary kept can be compared; the settings it knew by name are among the new ones
            after = {k: v for k, v in after.items() if k in before or k in ("hidden_characters", "text") and old.get("exists")}
            after.pop("text", None)
        diffs = _diff_summary(before, after, path)
        if not old.get("exists"):
            risky = [w for s, w in diffs if s == "high"]
            mine = not risky and _own(a_list(after.get("commands")))
            out.append({"path": path, "label": label, "change": "created" + (": " + "; ".join(risky)[:400] if risky else ": the guard's own hooks (pah install)" if mine else ""),
                        "severity": "high" if risky else "info" if mine else "medium",
                        "detail": json.dumps(after)[:300]})
            continue
        out += [{"path": path, "label": label, "change": words, "severity": sev, "detail": ""} for sev, words in diffs]
    for path, entry in now["dirs"].items():
        old = (base.get("dirs") or {}).get(path, {"files": {}})
        added = sorted(set(entry["files"]) - set(old["files"]))
        if old_format:  # older listings went three folders deep and kept the hash alone
            added = [k for k in added if len(Path(k).parts) <= 3 and k != "(more files)"] if len(old["files"]) < 2000 else []
        changed = sorted(k for k in set(entry["files"]) & set(old["files"]) if entry["files"][k].split(":")[0] != old["files"][k].split(":")[0]
                         or not old_format and entry["files"][k] != old["files"][k])
        removed = sorted(set(old["files"]) - set(entry["files"]) - {"(more files)"})
        if removed:
            ours = [k for k in removed if "personal-anti-hack" in k]
            out.append({"path": path, "label": entry["label"], "severity": "high" if ours else "medium" if "hooks" in entry["label"] else "low", "detail": "",
                        "change": ("the guard's own files are gone: " if ours else "files removed: ") + ", ".join((ours or removed)[:8])})
        if mine := [k for k in added if _own_file(path, k, guard)]:
            out.append({"path": path, "label": entry["label"], "change": "the guard's own hooks were added (pah install)", "severity": "info", "detail": ""})
            added = [k for k in added if k not in mine]
        if added:
            out.append({"path": path, "label": entry["label"], "change": "new files: " + ", ".join(added[:8]),
                        "severity": "high", "detail": ""})
        if changed:
            out.append({"path": path, "label": entry["label"], "change": "changed files: " + ", ".join(changed[:8]),
                        "severity": "high" if any("personal-anti-hack" in k for k in changed) or "hooks" in entry["label"] else "medium", "detail": ""})
    for key, value in now.get("run_keys", {}).items():
        if (base.get("run_keys") or {}).get(key) != value:
            out.append({"path": key, "label": "Windows Run key", "change": f"new or changed: {value}", "severity": "high",
                        "detail": ""})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(out, key=lambda c: order[c["severity"]])


def check(quiet: bool = False) -> list[dict]:
    if not BASELINE.exists():
        return []
    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    return compare(base, snapshot())
