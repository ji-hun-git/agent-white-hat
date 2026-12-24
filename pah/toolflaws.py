"""Known holes, by version, in the programs agents and MCP servers are made of: mcp-remote before 0.1.16 lets the server it talks to
run commands here, the MCP Inspector before 2.12.0 lets the server it inspects do so, and so on (data/toolflaws.json, built by
scripts/build_toolflaws.py). It ships with agent-white-hat, so the question is answered without a network; `--online` asks OSV about
every dependency instead.

An entry of a settings file that starts such a version, and a command that does, are asked about. A lockfile that pins one is told, as
advice: whether the hole matters there depends on how the library is used. What is on this computer already is looked at by the
checkup, npx's own store included: `npx -y mcp-remote` goes on running the copy it once fetched.
"""
from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path

from .compromised import ECOSYSTEMS, _key, _norm, _within, exact
from .model import Finding, clip, rule

DATA = Path(__file__).resolve().parent / "data" / "toolflaws.json"

R_TOOL_FLAW = rule(
    "PAH-P022", "Agent or MCP tool at a version with a known hole",
    "This version of a program that agents or MCP servers are made of has a published hole graded high or critical, for example one through which a "
    "server it connects to, or a page it reads, runs commands on this computer. The list ships with agent-white-hat, so the check needs no network.",
    "Update to the version named, and pin that one. npx and uvx keep a copy of what they fetched: write the version into the settings instead of clearing their store.",
    attack=("T1203", "T1195.001"), owasp=("LLM03",),
    refs=("https://github.com/advisories/GHSA-6xpm-ggf7-wc3p", "https://www.pillar.security/blog/inspecting-the-inspector-rce-in-mcps-official-debugging-tool"))


@lru_cache(maxsize=1)
def table() -> dict[tuple[str, str], list]:
    packages = json.loads(DATA.read_text(encoding="utf-8"))["packages"]
    return {(eco, _norm(name, eco)): rows for eco, names in packages.items() for name, rows in names.items()}


def _fixed(key, versions: str) -> str:
    """The version that closes the hole for this one: the end of the range it lies in, when that version is a fixed one."""
    for alternative in versions.split("||"):
        if _within(key, alternative):
            m = re.search(r"<(?!=)\s*(\S+)", alternative)
            return m.group(1) if m else ""
    return ""


def flaw(ecosystem: str, name: str, version: str | None) -> tuple[str, bool, bool] | None:
    """(what is wrong, whether one of the holes is critical, whether an update closes them) for an exact version."""
    eco, v = ECOSYSTEMS.get((ecosystem or "").lower()), exact(version)
    rows = table().get((eco, _norm(name, eco))) if eco and v and name else None
    key = _key(v) if rows else None
    found = [r for r in rows or () if key is not None and _within(key, r[0])]
    if not found:
        return None
    fixes = [_fixed(key, r[0]) for r in found]
    known = [f for f in fixes if f]
    worst = found[0]
    where = worst[1] if "://" in worst[1] else f"https://github.com/advisories/{worst[1]}"
    text = f"{name} {v} has {len(found)} known serious hole{'s' * (len(found) > 1)}{', the worst' if len(found) > 1 else ''}: {clip(worst[4], 140)} ({worst[2] or worst[1]}, {worst[3]}; {where}). "
    text += f"Fixed in {max(known, key=_key)}" + (f", except for {len(fixes) - len(known)}" if len(known) < len(fixes) else "") if known else "No fixed version is known"
    return text, worst[3] == "critical", bool(known)


def in_command(text: str) -> list[tuple[str, bool]]:
    """(what is wrong, whether an update closes it) for each package a command starts or installs by its version."""
    from .shields import installs

    if "@" not in text and "==" not in text:
        return []
    found = [flaw(eco, name, version) for eco, name, version in dict.fromkeys(installs(text)) if version]
    return [(f[0], f[2]) for f in found if f]


def findings(pins, context: str = "config") -> list[Finding]:
    """pins: (ecosystem, name, version, path, line) out of lockfiles and manifests. Advice: one finding per package and file."""
    out, seen = [], set()
    for eco, name, version, path, line in pins:
        found = flaw(eco, name, version)
        if found and (name.lower(), path) not in seen:
            seen.add((name.lower(), path))
            out.append(Finding(R_TOOL_FLAW, "low", path, line, found[0], f"{name}@{version}", context))
    return out


# ------------------------------------------------------------------------------------------------ this computer


def _stores() -> list[tuple[str, Path, str]]:
    """(ecosystem, folder, pattern of the packages in it): what npx, npm -g, uv tool and pipx have fetched."""
    home = Path.home()
    local, roaming = (Path(os.environ.get(k) or home / "AppData" / v) for k, v in (("LOCALAPPDATA", "Local"), ("APPDATA", "Roaming")))
    caches = [Path(c) for k in ("npm_config_cache", "NPM_CONFIG_CACHE") if (c := os.environ.get(k))] + ([local / "npm-cache"] if os.name == "nt" else []) + [home / ".npm"]
    out = [("npm", c / "_npx", "*/node_modules") for c in dict.fromkeys(caches)]
    out += [("npm", p, "node_modules") for p in ([roaming / "npm"] if os.name == "nt" else [Path("/usr/local/lib"), Path("/usr/lib"), Path("/opt/homebrew/lib"), home / ".npm-global" / "lib"])]
    tools = [Path(os.environ["UV_TOOL_DIR"])] if os.environ.get("UV_TOOL_DIR") else [roaming / "uv" / "tools"] if os.name == "nt" else [home / ".local" / "share" / "uv" / "tools"]
    tools += [home / "pipx" / "venvs", home / ".local" / "share" / "pipx" / "venvs", home / ".local" / "pipx" / "venvs"]
    out += [("pypi", t, pattern) for t in tools for pattern in ("*/Lib/site-packages" if os.name == "nt" else "*/lib/python*/site-packages",)]
    return out


def on_this_computer(limit: int = 400) -> list[tuple[str, str]]:
    """(folder, what is wrong) for each listed package that a store holds at a version with a hole. Reads names and versions only."""
    out: list[tuple[str, str]] = []
    npm = [n for e, n in table() if e == "npm"]
    pypi = {n for e, n in table() if e == "pypi"}
    for eco, store, pattern in _stores():
        try:
            folders = sorted(store.glob(pattern))[:limit] if store.is_dir() else []
        except OSError:
            continue
        for folder in folders:
            if eco == "npm":
                for name in npm:
                    try:
                        data = json.loads((folder / name / "package.json").read_text(encoding="utf-8"))
                    except (OSError, ValueError, RecursionError):
                        continue
                    if isinstance(data, dict) and (found := flaw(eco, name, str(data.get("version") or ""))):
                        out.append((str(folder / name), found[0]))
                continue
            try:
                entries = [e.name for e in os.scandir(folder) if e.name.endswith(".dist-info")]
            except OSError:
                continue
            for entry in entries:
                name, _, version = entry.removesuffix(".dist-info").partition("-")
                if _norm(name, "pypi") in pypi and (found := flaw(eco, _norm(name, "pypi"), version)):
                    out.append((str(folder / entry), found[0]))
    return out
