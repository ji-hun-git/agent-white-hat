"""What a project runs on that is too old to agree on keys in a post-quantum way. An update is most of the work here: OpenSSL 3.5, Go 1.24,
Node 22.20 and 24.5, rustls 0.23.27, Caddy 2.10 and Traefik 3.4.2 offer X25519MLKEM768 by themselves.

Only what a file states for certain is listed. "node:22" is whatever was built last, so it is left alone; "node:22.11" is not. Of the stages of
a Dockerfile the last one counts, because that is what runs, and a Go image wherever it stands, because a Go program carries its own TLS."""
from __future__ import annotations

import re
from pathlib import Path

# Release notes and image sources, read on 2026-12-24; docs/quantum.md lists them.
_FROM = re.compile(r"(?mi)^[ \t]*FROM[ \t]+(?:--platform=\S{1,60}[ \t]+)?([\w./:@${}-]{2,200})(?:[ \t]+AS[ \t]+([\w.-]{1,80}))?[ \t]*(?:#.*)?$")
_IMAGE = re.compile(r"(?m)^[ \t]*(?:-[ \t]+)?image:[ \t]*[\"']?([\w./:@-]{2,200})[\"']?[ \t]*(?:#.*)?$")
_GO_LINE = re.compile(r"(?m)^go[ \t]+1\.(\d{1,3})(?:\.\d+|rc\d+)?[ \t]*(?://.*)?$")
_GO_OFF = re.compile(r"\btlsmlkem=0\b")
_NODE = re.compile(r"(?m)^[ \t]*(?:nodejs?[ \t]+)?v?(\d{1,2})(?:\.(\d{1,3}))?(?:\.\d{1,3})?[ \t]*$")
_RUSTLS = re.compile(r"(?m)^name = \"rustls\" ?\nversion = \"0\.(\d{1,3})\.(\d{1,3})")
_OLD_SYSTEM = re.compile(r"(?:^|-)(?:slim-)?(bookworm|bullseye|buster|stretch|jammy|noble|focal|bionic|alpine3\.(?:\d|1\d|2[01]))(?:-|$)")
_NAMES = {"bookworm": "Debian 12", "bullseye": "Debian 11", "buster": "Debian 10", "stretch": "Debian 9", "noble": "Ubuntu 24.04", "jammy": "Ubuntu 22.04", "focal": "Ubuntu 20.04", "bionic": "Ubuntu 18.04"}
_SYSTEM = "{} has an OpenSSL older than 3.5"


def _version(tag: str) -> tuple[int, ...]:
    m = re.match(r"v?(\d+(?:\.\d+){0,2})(?![\w.])", tag)
    return tuple(int(n) for n in m.group(1).split(".")) if m else ()


def _node(version: tuple[int, ...]) -> str | None:
    """Node.js carries its own OpenSSL. A line without a second number is the newest of its kind."""
    if not version or version[0] < 4:
        return None
    if version[0] < 22 or version[0] == 23:
        return f"Node.js {version[0]} never got OpenSSL 3.5: move to 22.20, 24.5 or newer"
    least = {22: 20, 24: 5}.get(version[0], 0)
    return f"Node.js {version[0]}.{version[1]} is older than {version[0]}.{least}" if len(version) > 1 and version[1] < least else None


def image(name: str) -> str | None:
    """Why this image cannot, or None when it can or when the name does not say."""
    name = name.partition("@")[0]
    path, _, tag = name.rpartition(":") if ":" in name.rsplit("/", 1)[-1] else (name, "", "")
    base, version, tag = path.rsplit("/", 1)[-1].lower(), _version(tag), tag.lower()
    if not tag or "$" in name:
        return None
    if base == "golang":
        return f"Go 1.{version[1]} is older than 1.24" if len(version) > 1 and version[0] == 1 and version[1] < 24 else None
    if base == "node":
        return _node(version)
    if base == "caddy":
        return f"Caddy 2.{version[1]} is older than 2.10" if len(version) > 1 and version[0] == 2 and version[1] < 10 else None
    if base == "traefik":
        old = len(version) > 1 and (version[0] == 3 and (version[1] < 4 or version[1] == 4 and len(version) > 2 and version[2] < 2) or version[0] == 2 and (version[1] < 11 or version[1] == 11 and len(version) > 2 and version[2] < 26))
        return f"Traefik {'.'.join(map(str, version))} is older than 3.4.2 and 2.11.26" if old else None
    if base in ("debian", "ubuntu", "alpine"):
        known = re.match(r"(?:slim-)?([a-z]+)", tag)
        if known and known.group(1) in _NAMES:
            return _SYSTEM.format(_NAMES[known.group(1)])
        old = {"debian": bool(version) and version[0] < 13, "ubuntu": bool(version) and version < (25, 10), "alpine": len(version) > 1 and version < (3, 22)}[base]
        return _SYSTEM.format(f"{base.capitalize()} {tag.split('-')[0]}") if old else None
    if m := _OLD_SYSTEM.search(tag):
        return _SYSTEM.format(_NAMES.get(m.group(1), "Alpine " + m.group(1)[6:]))
    if "mcr.microsoft.com/dotnet/" in name and version == (10, 0) and re.fullmatch(r"10\.0", tag):
        return _SYSTEM.format("Ubuntu 24.04, on which this .NET image stands,")
    if base == "nginx" and len(version) > 1 and version < (1, 28) and "alpine" not in tag:
        return _SYSTEM.format("the Debian this nginx image was built on")
    return None


def outdated(text: str, rel: str) -> list[tuple[int, str]]:
    """(position, what is too old) for one file."""
    name, out = Path(rel).name.lower(), []
    text = text.replace("\r\n", " \n")  # files from Windows; of the same length, so that the positions stay
    if name.startswith(("dockerfile", "containerfile")) or name.endswith((".dockerfile", ".containerfile")):
        stages = list(_FROM.finditer(text))
        named = {m.group(2).lower(): m for m in stages if m.group(2)}
        runs = stages[-1] if stages else None
        for _ in range(20):  # the last stage may continue an earlier one
            if runs is None or runs.group(1).lower() not in named or named[runs.group(1).lower()] is runs:
                break
            runs = named[runs.group(1).lower()]
        for m in stages:
            if (m is runs or re.search(r"(?:^|/)golang:", m.group(1))) and (why := image(m.group(1))):
                out.append((m.start(1), why))
    elif name.endswith((".yml", ".yaml")) and "image:" in text:
        out += [(m.start(1), why) for m in _IMAGE.finditer(text) if (why := image(m.group(1)))]
    elif name == "go.mod":
        if (m := _GO_LINE.search(text)) and int(m.group(1)) < 24:
            out.append((m.start(), f"a program whose go.mod says go 1.{m.group(1)} leaves it off, with a newer Go as well: raise the line to 1.24"))
    elif name in (".nvmrc", ".node-version", ".tool-versions"):
        for m in _NODE.finditer(text):
            if (name != ".tool-versions" or m.group().lstrip().startswith("node")) and (why := _node(tuple(int(g) for g in m.groups() if g))):
                out.append((m.start(), why))
    elif name == "cargo.lock":
        for m in _RUSTLS.finditer(text):
            if (int(m.group(1)), int(m.group(2))) < (23, 27):
                out.append((m.start(), f"rustls 0.{m.group(1)}.{m.group(2)} is older than 0.23.27, which prefers it"))
    if name.endswith((".go", ".env", ".sh", ".service", "go.mod", ".yml", ".yaml")) or "dockerfile" in name:
        out += [(m.start(), "tlsmlkem=0 switches it off in Go") for m in _GO_OFF.finditer(text)][:20]
    return out


def reads(name: str) -> bool:
    """Whether a file that `pah pqc` would otherwise leave out is read for this."""
    low = name.lower()
    return low.startswith(("dockerfile", "containerfile")) or low.endswith((".dockerfile", ".containerfile")) or low in ("go.mod", ".nvmrc", ".node-version", ".tool-versions", "cargo.lock")
