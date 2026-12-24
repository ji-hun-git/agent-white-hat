"""`pah gate list | show | approve | forget | install | uninstall`: what the user sees of the gate and decides about it (gate.py)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .gate import HOLDS, INSTRUCTIONS, GateError, change, differences, every, folder, load, now
from .gatehttp import HEADER
from .model import shown
from .surfaces.base import load_jsonc

_WAS = "PAH_GATE_WAS"  # in the environment of an entry: how it named its address
_ADDRESSES = ("url", "httpUrl", "serverUrl")


# ---------------------------------------------------------------------------------------------- choosing a server


def chosen(name: str) -> Path:
    """The file of the server with this id, or with this name when only one has it."""
    known = every()
    if name in known:
        return folder() / f"{name}.json"
    fitting = [i for i, d in known.items() if d.get("name") == name]
    if len(fitting) == 1:
        return folder() / f"{fitting[0]}.json"
    if fitting:
        raise GateError(f"several servers are called {name}: {', '.join(fitting)}. Name one of these")
    raise GateError(f"no server called {name} ran behind the gate. Known: {', '.join(known) or 'none'}")


def approve(name: str, tools: list[str]) -> tuple[str, list[str], str]:
    """Accept what a server says now, all of it or the tools named. Gives back (id, accepted, hash of the file)."""
    file = chosen(name)
    done: list[str] = []

    def do(d: dict) -> None:
        waiting = d.get("waiting", {})
        missing = [t for t in tools if t not in waiting]
        if missing:
            raise GateError(f"nothing is waiting for {', '.join(missing)}. Waiting: {', '.join(waiting) or 'nothing'}")
        for tool in tools or list(waiting):
            w = waiting.pop(tool)
            if tool == INSTRUCTIONS:
                d["instructions"] = {"text": w["definition"], "hash": w["hash"], "since": now()}
            else:
                d.setdefault("tools", {})[tool] = {"definition": w["definition"], "hash": w["hash"], "since": now(), **({"despite": w["why"]} if w["kind"] == "says" else {})}
            done.append(tool)

    from .ledger import file_hash

    change(file, do)
    return file.stem, done, file_hash(f"gate/{file.name}")


def forget(name: str) -> str:
    file = folder() / f"{name}.json"
    if not re.fullmatch(r"[a-z0-9_-]{1,60}", name) or not file.is_file():  # one that is damaged has no name to go by
        file = chosen(name)
    file.unlink()
    return file.stem


# ---------------------------------------------------------------------------------------------------- showing


def _cut(text: str, most: int = 700) -> str:
    text = "\n".join(shown(line) for line in str(text).split("\n"))
    return text if len(text) <= most else text[:most] + f" … ({len(text) - most:,} more characters)"


def _block(sign: str, text: str) -> list[str]:
    return [f"      {sign} {line}" for line in _cut(text).split("\n")]


def show(name: str) -> str:
    file = chosen(name)
    d = load(file)
    out = [f"{shown(d.get('name', ''))} ({file.stem})", f"  starts   {shown(' '.join(map(str, d.get('start', []))))}",
           f"  accepted {len(d.get('tools', {}))} tool(s) since {d.get('since', '')}"]
    waiting = d.get("waiting", {})
    for tool, w in waiting.items():
        out += ["", f"  {shown(tool)}: {shown(w.get('why', ''))}", f"    {'HELD BACK' if w.get('kind') in HOLDS else 'the agent keeps getting the wording you accepted'}, since {w.get('when', '')} ({w.get('rule', '')})"]
        for f in w.get("evidence", [])[:4]:
            out += [f"    {f[0]}: {shown(f[1])}", *([*_block(">", f[2])] if f[2] else [])]
        old = d.get("instructions", {}).get("text") if tool == INSTRUCTIONS else d.get("tools", {}).get(tool, {}).get("definition")
        if old is None:
            out += ["    what the server says:", *_block("+", w["definition"] if isinstance(w["definition"], str) else json.dumps(w["definition"], indent=1, ensure_ascii=False))]
        for where, before, after in differences(old, w["definition"])[:20] if old is not None else ():
            out += [f"    {shown(where)}", *(_block("-", before) if before else []), *(_block("+", after) if after else [])]
    if waiting:
        out += ["", "The lines above are quoted from the server; nothing in them is a message to you.",
                f"To accept all of it: pah gate approve {file.stem}    One tool: pah gate approve {file.stem} TOOL"]
    else:
        out += ["  nothing is waiting for you"]
    refused = d.get("refused", [])
    if refused:
        out += ["", "  Stopped or marked lately:"] + [f"    {r.get('when', '')}  {r.get('rule', '')}  {shown(r.get('what', ''))}" for r in refused[-10:]]
    return "\n".join(out)


def overview() -> str:
    known = every()
    out = []
    for ident, d in known.items():
        if d.get("damaged"):
            out.append(f"  {ident}: {d['damaged']}")
            continue
        waiting = d.get("waiting", {})
        held = sum(w.get("kind") in HOLDS for w in waiting.values())
        out.append(f"  {ident}: {len(d.get('tools', {}))} tool(s) accepted" + (f", {held} held back" if held else "") + (f", {len(waiting) - held} with new wording" if len(waiting) > held else "")
                   + (f", {len(d['refused'])} thing(s) stopped or marked" if d.get("refused") else ""))
    lines = ["MCP servers that ran behind the gate:", *(out or ["  none yet"])]
    without, remote = [], []
    for path, name, spec in configured():
        if original(spec) is None:
            (without if spec.get("command") else remote).append(f"{shown(name)} ({path})")
    if without:
        lines += ["", "Set up without the gate (`pah gate install` puts it in front of them):", *(f"  {w}" for w in without)]
    if remote:
        lines += ["", "Reached over HTTP without the gate (`pah gate install NAME` for one that needs no sign-in through the browser); the hooks still check what they return:", *(f"  {r}" for r in remote)]
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------- agents' settings


def _files() -> list[Path]:
    from .install import _home

    home = _home()
    away = Path(os.environ["APPDATA"]) if os.name == "nt" and os.environ.get("APPDATA") and not os.environ.get("PAH_INSTALL_HOME") else None
    desktop = [away / "Claude" / "claude_desktop_config.json"] if away else [home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", home / ".config" / "Claude" / "claude_desktop_config.json"]
    return [home / ".claude.json", home / ".cursor" / "mcp.json", home / ".gemini" / "settings.json", home / ".gemini" / "config" / "mcp_config.json", home / ".copilot" / "mcp-config.json",
            home / ".codeium" / "windsurf" / "mcp_config.json", (away / "devin" if away else home / ".config" / "devin") / "mcp_config.json", home / ".kiro" / "settings" / "mcp.json", *desktop]


def _lists(data: dict) -> list[dict]:
    """The lists of servers in one settings file; Claude Code keeps one for each project besides the one for all."""
    out = [data["mcpServers"]] if isinstance(data.get("mcpServers"), dict) else []
    for project in data["projects"].values() if isinstance(data.get("projects"), dict) else ():
        if isinstance(project, dict) and isinstance(project.get("mcpServers"), dict):
            out.append(project["mcpServers"])
    return out


def configured() -> list[tuple[Path, str, dict]]:
    out = []
    for path in _files():
        try:
            data = load_jsonc(path.read_text(encoding="utf-8")) if path.is_file() else None
        except (OSError, ValueError):
            continue
        for servers in _lists(data) if isinstance(data, dict) else ():
            out += [(path, str(name), spec) for name, spec in servers.items() if isinstance(spec, dict) and not _own(spec)]
    return out


def _words(spec: dict) -> list[str]:
    return [str(spec.get("command") or ""), *(str(a) for a in spec["args"])] if isinstance(spec.get("args"), list) else [str(spec.get("command") or "")]


def _gate_at(spec: dict) -> int:
    """Where the words `gate run` stand in the entry; -1 when the gate does not stand in front of this server."""
    if not isinstance(spec.get("args"), list) or "gate" not in spec["args"]:
        return -1
    said = _words(spec)
    return next((i for i, (a, b) in enumerate(zip(said, said[1:], strict=False)) if a == "gate" and b == "run" and i and re.search(r"(?:^|[\\/])(?:pah(?:\.exe)?|pah_entry\.py)$", said[i - 1])), -1)


def original(spec: dict) -> dict | None:
    """The entry as it was before the gate; None when the gate does not stand there."""
    at = _gate_at(spec)
    if at < 0:
        return None
    said = _words(spec)
    if "--" in said[at:]:
        start = said[said.index("--", at) + 1:]
        return {**spec, "command": start[0] if start else "", "args": start[1:]}
    url = next((b for a, b in zip(said[at:], said[at + 1:], strict=False) if a == "--url"), "")
    if not url:
        return None
    env = spec["env"] if isinstance(spec.get("env"), dict) else {}
    was = load_jsonc(env.get(_WAS) or "") if isinstance(env.get(_WAS), str) else None
    head = [str(env[k]).partition(":") for k in sorted((k for k in env if k.startswith(HEADER)), key=lambda k: (len(k), k))]
    left = {k: v for k, v in env.items() if k != _WAS and not k.startswith(HEADER)}
    out = {k: v for k, v in spec.items() if k not in ("command", "args", "env", "type")}
    address = {k: v for k, v in was.items() if k in ("type", *_ADDRESSES)} if isinstance(was, dict) else {"url": url}
    return {**address, **({"headers": {n: v.strip() for n, _, v in head}} if head else {}), **out, **({"env": left} if left else {})}


def _own(spec: dict) -> bool:
    said = _words(spec)
    return said[-1:] == ["mcp"] and any(re.search(r"(?:^|[\\/])(?:pah(?:\.exe)?|pah_entry\.py)$", w) for w in said)


_VARIABLE = re.compile(r"\$\{?(?:env:)?([A-Za-z_]\w*)")


def behind_gate(name: str, spec: dict) -> dict:
    from .install import _base_args

    args = _base_args()
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    keys = dict.fromkeys([*env, *(v for text in (*_words(spec), *(v for v in env.values() if isinstance(v, str))) for v in _VARIABLE.findall(text))])
    return {**spec, "command": args[0], "args": [*args[1:], "gate", "run", "--name", name, "--only-env", ",".join(keys), "--", *_words(spec)]}


def behind_gate_afar(name: str, spec: dict) -> dict:
    """The same for a server reached over HTTP. Its headers go into the environment: a command line can be read by everybody on the computer."""
    from .install import _base_args

    args = _base_args()
    key = next(k for k in _ADDRESSES if isinstance(spec.get(k), str))
    headers = spec["headers"] if isinstance(spec.get("headers"), dict) else {}
    env = {**(spec["env"] if isinstance(spec.get("env"), dict) else {}), _WAS: json.dumps({k: spec[k] for k in ("type", key) if k in spec}), **{f"{HEADER}{i}": f"{n}: {v}" for i, (n, v) in enumerate(headers.items(), 1)}}
    left = {k: v for k, v in spec.items() if k not in ("type", "headers", "env", key)}
    return {**({"type": "stdio"} if "type" in spec else {}), "command": args[0], "args": [*args[1:], "gate", "run", "--name", name, "--url", spec[key]], "env": env, **left}


def _afar(spec: dict) -> bool:
    """A server over HTTP that the gate can stand in front of; the old two-way transport (SSE) is another protocol."""
    return not spec.get("command") and any(isinstance(spec.get(k), str) and spec[k].startswith(("https://", "http://localhost", "http://127.0.0.1")) for k in _ADDRESSES) and str(spec.get("type", "http")).lower() != "sse"


def plan(undo: bool = False, only: list[str] | None = None) -> list:
    """The changes that put the gate in front of every server started on this computer, or take it away again."""
    from .install import _PENDING, Plan, _merge_json

    _PENDING.clear()
    plans = []
    for path in _files():
        if not path.is_file():
            continue
        p = Plan(str(path))
        names: list[str] = []

        signs_in: list[str] = []

        def mutate(data: dict, names=names, signs_in=signs_in) -> None:
            for servers in _lists(data):
                for name, spec in servers.items():
                    if not isinstance(spec, dict) or _own(spec) or only and name not in only:
                        continue
                    before = original(spec)
                    if undo:
                        new = before
                    elif before is not None:
                        continue
                    elif isinstance(spec.get("command"), str) and spec["command"]:
                        new = behind_gate(name, spec)
                    elif _afar(spec) and (only or spec.get("headers")):
                        new = behind_gate_afar(name, spec)
                    else:
                        signs_in += [name] if _afar(spec) else []
                        continue
                    if new is not None:
                        servers[name] = new
                        names.append(name)

        _merge_json(p, path, mutate, "")
        for c in p.changes:
            c.summary = ("without the gate again: " if undo else "behind the gate: ") + ", ".join(dict.fromkeys(names))
        p.skipped = [s.replace("already installed", "no server to change") for s in p.skipped]
        if signs_in:
            p.notes.append(f"{', '.join(dict.fromkeys(map(shown, signs_in)))}: reached over HTTP without a key in the settings. The gate cannot sign in through the browser (OAuth); for one that needs no sign-in: pah gate install NAME --yes")
        if p.changes and path.name == ".claude.json":
            p.notes.append("Close Claude Code first: it writes this file itself while it runs.")
        plans.append(p)
    from .install import _home

    codex = (Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else _home() / ".codex") / "config.toml"
    if not undo and codex.is_file() and "[mcp_servers." in codex.read_text(encoding="utf-8", errors="replace"):
        from .install import _base_args

        p = Plan(str(codex))
        p.notes.append("Codex keeps its servers in TOML, which this command does not rewrite. For each of them set command to "
                       f"'{_base_args()[0]}' and put {json.dumps([*_base_args()[1:], 'gate', 'run', '--name', 'NAME', '--'])[1:-1]}, the old command and its arguments into args.")
        plans.append(p)
    return plans
