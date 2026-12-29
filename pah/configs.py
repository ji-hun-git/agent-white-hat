"""Reading the configuration files of agents and editors: JSON with comments, TOML, and every command nested anywhere in one. On its own, since
the first screen, `pah install` and the start of a session read settings too and need nothing of a scan.
"""
from __future__ import annotations

import json


def load_jsonc(text: str):
    """JSON with comments and trailing commas (VS Code, devcontainer, Claude settings). Windows PowerShell puts a mark in front of what it writes."""
    text = text.removeprefix("\ufeff")
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    if len(text) > 8_000_000:
        return None
    out, i, n, in_str, comma = [], 0, len(text), False, -1  # comma: where the last one stands in `out`, as long as only blanks and comments follow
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
            in_str, comma = True, -1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        elif c == ",":
            comma = len(out)
        elif not c.isspace():
            if c in "}]" and comma >= 0:
                out[comma] = ""
            comma = -1
        out.append(c)
        i += 1
    try:
        return json.loads("".join(out))
    except (ValueError, RecursionError):
        return None


def settings_in(text: str) -> dict | None:
    """What a settings file says. One with nothing in it says nothing yet; None: it cannot be read."""
    data = load_jsonc(text) if text.removeprefix("\ufeff").strip() else {}
    return data if isinstance(data, dict) else None


def load_toml(text: str):
    try:
        import tomllib
    except ImportError:  # Python 3.10
        from . import tomlish

        return tomlish.loads(text)
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return None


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
