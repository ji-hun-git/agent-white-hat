"""Exact dependency versions from lockfiles and pinned manifests, for known-vulnerability lookups.

Only what the files say is read; nothing is resolved or installed. Ecosystem names are OSV's.
"""
from __future__ import annotations

import json
import posixpath
import re

from .text import a_dict, a_list

NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
# Each pattern has one way to match any given text: a hostile lockfile must not make them backtrack (an indented
# line matched as [ \t]+[^\n]* had a split per leading space, which doubled the work with every line).
_YARN_BLOCK = re.compile(r'(?m)^"?((?:@[^@\s",/]+/)?[^@\s",/]+)@[^\n]*:[ \t\r]*\n(?:[ \t][^\n]*\n)*?[ \t]+version:?[ \t]+"?([^"\s]+)"?')
# pnpm 6+ keys read /name@1.2.3 or name@1.2.3(peer); pnpm 7's lockfile 5.x reads /name/1.2.3 or /name/1.2.3_peer@4.5.6
_PNPM_KEY = re.compile(r"(?m)^[ \t]{2}['\"]?(?:/?((?:@[^@\s'\"/]+/)?[^@\s'\"(/]+)@|/((?:@[^@\s'\"/]+/)?[^@\s'\"(/_]+)/)"
                       r"(\d[^\s/_('\":]*)")
_TOML_PACKAGE = re.compile(r'(?ms)^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"')
_REQ_PIN = re.compile(r"(?m)^[ \t]*([A-Za-z0-9][\w.\-]*)(?:\[[^\]]*\])?[ \t]*==[ \t]*([\w.!+\-]+)")
_GEM_SPEC = re.compile(r"(?m)^ {4}([A-Za-z0-9][\w.\-]*) \(([\d][^)\s,]*)\)$")
_GO_SUM = re.compile(r"(?m)^(\S+) v([^\s/]+) h1:")


def _line(text: str, needle: str) -> int:
    pos = text.find(needle)
    return text.count("\n", 0, pos) + 1 if pos >= 0 else 0


def _numbered(rx: re.Pattern, text: str):
    """(match, line) for each match of rx. Lines are counted on from the previous match: counting from the start of
    the file for every match took 25 seconds on a 6 MB yarn.lock and a minute on a 40,000-line go.sum."""
    line, last = 1, 0
    for m in rx.finditer(text):
        line += text.count("\n", last, m.start())
        last = m.start()
        yield m, line


def pins_in(path: str, text: str) -> list[tuple[str, str, str, int]]:
    """(ecosystem, name, version, line) pinned by one file."""
    name = posixpath.basename(path).lower()
    out: list[tuple[str, str, str, int]] = []
    if name in NPM_LOCKS:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return out
        if not isinstance(data, dict):
            return out
        for key, info in (data["packages"] if isinstance(data.get("packages"), dict) else {}).items():
            if key and isinstance(info, dict) and info.get("version") and not info.get("link"):
                out.append(("npm", key.rsplit("node_modules/", 1)[-1], str(info["version"]), 0))

        def walk(deps: dict) -> None:
            for dep, info in (deps if isinstance(deps, dict) else {}).items():
                if isinstance(info, dict) and info.get("version"):
                    out.append(("npm", dep, str(info["version"]), 0))
                    walk(info.get("dependencies") or {})

        if not data.get("packages"):
            walk(data.get("dependencies") or {})
    elif name == "yarn.lock":
        out += [("npm", m.group(1), m.group(2), line) for m, line in _numbered(_YARN_BLOCK, text)]
    elif name == "pnpm-lock.yaml":
        out += [("npm", m.group(1) or m.group(2), m.group(3), line) for m, line in _numbered(_PNPM_KEY, text)]
    elif name in ("poetry.lock", "uv.lock", "pdm.lock"):
        out += [("PyPI", m.group(1), m.group(2), line) for m, line in _numbered(_TOML_PACKAGE, text)]
    elif name == "cargo.lock":
        out += [("crates.io", m.group(1), m.group(2), line) for m, line in _numbered(_TOML_PACKAGE, text)]
    elif name == "pipfile.lock":
        try:
            data = a_dict(json.loads(text))
        except (ValueError, RecursionError):
            return out
        for section in ("default", "develop"):
            for dep, info in a_dict(data.get(section)).items():
                version = str(a_dict(info).get("version", "")).lstrip("=")
                if version:
                    out.append(("PyPI", dep, version, _line(text, f'"{dep}"')))
    elif re.fullmatch(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)", name):
        out += [("PyPI", m.group(1), m.group(2), line) for m, line in _numbered(_REQ_PIN, text)]
    elif name == "gemfile.lock":
        out += [("RubyGems", m.group(1), m.group(2), line) for m, line in _numbered(_GEM_SPEC, text)]
    elif name == "composer.lock":
        try:
            data = a_dict(json.loads(text))
        except (ValueError, RecursionError):
            return out
        for section in ("packages", "packages-dev"):
            for pkg in a_list(data.get(section)):
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and pkg["name"] and pkg.get("version"):
                    out.append(("Packagist", pkg["name"], str(pkg["version"]).lstrip("v"), _line(text, pkg["name"])))
    elif name == "go.sum":
        seen = set()
        for m, line in _numbered(_GO_SUM, text):
            if (m.group(1), m.group(2)) not in seen:
                seen.add((m.group(1), m.group(2)))
                out.append(("Go", m.group(1), m.group(2), line))
    return out


def pinned(files: dict) -> list[tuple[str, str, str, str, int]]:
    """(ecosystem, name, version, path, line) across a scanned tree, one entry per package and version."""
    seen: dict[tuple[str, str, str], tuple[str, str, str, str, int]] = {}
    for rel, f in files.items():
        if f.text is None or "node_modules/" in rel or "!/" in rel:
            continue
        for eco, name, version, line in pins_in(rel, f.text):
            seen.setdefault((eco, name, version), (eco, name, version, rel, line))
    return list(seen.values())
