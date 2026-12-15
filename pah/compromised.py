"""Versions of established packages that attackers published: maintainer accounts taken over, release workflows
turned against their own projects, and the worms that spread through both (debug 4.4.2 and chalk 5.6.1, nx 21.5.0,
@ctrl/tinycolor 4.1.1, keyv 6.0.0, litellm 1.82.7, event-stream 3.3.6 ...).

The list ships with agent-white-hat (data/compromised.json), so it answers offline and on a machine that has never
been online. The scan reports a lockfile, a pinned manifest or an installed package (node_modules/<name>/package.json)
at one of these versions; the guard stops an agent from installing one by its version, or an unversioned install
when every version from some release on is listed, and from writing one into a manifest or lockfile.

scripts/build_compromised.py builds the list from the GitHub Advisory Database (malware and takeover advisories that
name one of the ~32,000 established npm and PyPI packages bundled in data/), from the compromised releases in
Datadog's malicious-packages dataset and its Shai-Hulud 2.0 and TeamPCP indicator lists, and from versions the
incident catalog names. Packages that were malicious from their first release are not in it: there are hundreds of
thousands, most of them gone within days, and the look-alike rule and `--online` (OSV) are for those.

PAH_KNOWN_BAD=0 turns the list off. The held-out evaluations do that (bench/independent.py): they draw their
malicious samples from the same Datadog dataset, and a sample that pins its own infected siblings would otherwise be
caught by the list rather than by the rules being measured.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .model import Finding, clip, rule
from .text import line_number

DATA = Path(__file__).resolve().parent / "data" / "compromised.json"

R_COMPROMISED = rule(
    "PAH-P021", "Dependency version is a known malicious release",
    "This version was published by an attacker, usually with a maintainer's stolen account or token or through the "
    "project's own release workflow, and is listed as malicious (GitHub Advisory Database, Datadog's malicious-packages "
    "dataset and indicator lists, or the incident catalog). "
    "Most of these releases run their payload while installing, before any code is imported. The list ships with "
    "agent-white-hat, so the check needs no network.",
    "Do not install it. Pick a version released after the fix (the advisory says which), regenerate the lockfile and "
    "make sure no copy is left in node_modules or a virtual environment. If it was installed, treat the machine as "
    "compromised and rotate the credentials it could reach; `pah incident show <id>` lists the steps when the incident "
    "is named.",
    attack=("T1195.002",), owasp=("LLM03",),
    refs=("https://github.com/advisories?query=type%3Amalware", "https://github.com/ossf/malicious-packages"))

# Ecosystem names as lockfiles (OSV), commands and manifests spell them, to the list's.
ECOSYSTEMS = {"npm": "npm", "pypi": "pypi", "crates.io": "crates", "crates": "crates", "rubygems": "rubygems"}

_VERSION = re.compile(r"(\d+(?:\.\d+)*)([-+._]?[0-9A-Za-z][0-9A-Za-z.+_-]*)?")
_BOUND = re.compile(r"\s*(>=|<=|>|<|=)\s*([^\s,]+)\s*")
_WILDCARD = re.compile(r"(?:^|\.)[xX*](?:\.|$)")
_NODE_MODULES_MANIFEST = re.compile(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/@]+)/package\.json$")
_JSON_PAIR = re.compile(r'"((?:@[\w.~-]+/)?[\w.~-]+)"[ \t]*:[ \t]*"([^"\n]{1,60})"')


@dataclass(frozen=True)
class Hit:
    ecosystem: str
    name: str
    version: str  # as found, or "" for an unversioned install
    versions: str  # what the source lists: "= 5.6.1", ">= 4.1.1, <= 4.1.2", ">= 1.0.16" or "*" (every version)
    ref: str
    published: str
    summary: str
    incident: str

    @property
    def url(self) -> str:
        if self.ref.startswith("GHSA-"):
            return f"https://github.com/advisories/{self.ref}"
        source = _data().get("sources", {}).get(self.ref)
        return source["url"] if source else self.ref

    def message(self) -> str:
        name = clip(self.name, 120)
        if self.versions == "*":
            what = f"{name} ({self.ecosystem}): every version is listed as malicious"
        elif not self.version:
            what = (f"{name} ({self.ecosystem}) without a version installs the latest release, and every release "
                    f"{self.versions.replace(' ', '')} is listed as malicious")
        else:
            what = f"{name} {clip(self.version, 60)} ({self.ecosystem}) is a malicious release"
        source = _data().get("sources", {}).get(self.ref)
        summary = self.summary or (source["name"] if source else "")
        about = f"{summary}; " if summary else ""
        incident = f"; incident {self.incident}" if self.incident else ""
        return f"{what} ({about}{self.url}{incident})"


def _norm(name: str, eco: str) -> str:
    name = name.strip().lower()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", name)
    if eco == "crates":
        return name.replace("_", "-")
    return name


def exact(version: str | None) -> str | None:
    """The version when the text names exactly one (5.6.1, =5.6.1, v5.6.1, ==1.82.7), else None: ^5.6.1, ~1.2, 1.x,
    >=1, *, tags, aliases and URLs name ranges or sources."""
    if not version or len(version) > 100:
        return None
    v = re.sub(r"^(?:==?|v)+", "", version.strip())
    if not _VERSION.fullmatch(v) or _WILDCARD.search(v):
        return None
    return v


def _key(version: str):
    m = _VERSION.fullmatch(version.strip().lstrip("v")) if len(version) <= 100 else None
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:  # 1.0.0, 1.0 and 1 are the same release
        nums.pop()
    rest = (m.group(2) or "").split("+", 1)[0].lstrip("-._").lower()
    if not rest:
        return (tuple(nums), 1, "")
    if re.match(r"(?:post|rev|r)\d", rest):  # a PEP 440 post-release comes after its release
        return (tuple(nums), 2, rest)
    return (tuple(nums), 0, rest)  # pre-releases (1.2.3-beta.1, 1.2.3rc1) come before it


def _bounds(versions: str) -> list[tuple[str, tuple]] | None:
    out = []
    for part in versions.split(","):
        m = _BOUND.fullmatch(part)
        key = _key(m.group(2)) if m else None
        if key is None:
            return None  # never guess at a range we cannot read
        out.append((m.group(1), key))
    return out


def _within(key, versions: str) -> bool:
    """versions: constraints that must all hold ("> = 1.0.0, < 1.2.11"); alternatives are joined by "||"."""
    for alternative in versions.split("||"):
        bounds = _bounds(alternative)
        if bounds and all({"=": key == b, ">": key > b, ">=": key >= b, "<": key < b, "<=": key <= b}[op]
                          for op, b in bounds):
            return True
    return False


def _open_ended(versions: str) -> bool:
    """Every release from some version on is listed, so whatever an unversioned install resolves to is listed too."""
    for alternative in versions.split("||"):
        bounds = _bounds(alternative)
        if bounds and all(op in (">", ">=") for op, _ in bounds):
            return True
    return False


@lru_cache(maxsize=1)
def _data() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def enabled() -> bool:
    return os.environ.get("PAH_KNOWN_BAD", "1") != "0"


@lru_cache(maxsize=1)
def table() -> dict[tuple[str, str], tuple[tuple[str, str, str, str, str], ...]]:
    out: dict[tuple[str, str], list] = {}
    for eco, packages in _data()["packages"].items():
        for name, rows in packages.items():
            out.setdefault((eco, _norm(name, eco)), []).extend(tuple(r) for r in rows)
    return {k: tuple(v) for k, v in out.items()}


def lookup(ecosystem: str, name: str, version: str | None = None) -> Hit | None:
    """The listed release this package and version are, if any. version None (or a range) is an unversioned install:
    it matches only when every version, or every version from some release on, is listed."""
    eco = ECOSYSTEMS.get((ecosystem or "").lower())
    if not eco or not name or not enabled():
        return None
    rows = table().get((eco, _norm(name, eco)))
    if not rows:
        return None
    v = exact(version)
    key = _key(v) if v else None
    for versions, ref, published, summary, incident in rows:
        if versions == "*" or (key is not None and _within(key, versions)) or (key is None and _open_ended(versions)):
            return Hit(eco, name, v or "", versions, ref, published, summary, incident)
    return None


def findings(packages, context: str = "config") -> list[Finding]:
    """packages: (ecosystem, name, version, path, line). One finding per package, version and file."""
    out: list[Finding] = []
    seen = set()
    for eco, name, version, path, line in packages:
        hit = lookup(eco, name, version)
        if hit is None or (hit.ecosystem, _norm(name, hit.ecosystem), hit.version, path) in seen:
            continue
        seen.add((hit.ecosystem, _norm(name, hit.ecosystem), hit.version, path))
        evidence = f"{name}@{hit.version}" if hit.version else name
        out.append(Finding(R_COMPROMISED, "critical", path, line, hit.message(), clip(evidence), context))
    return out


def _line(text: str, needle: str) -> int:
    pos = text.find(needle)
    return line_number(text, pos) if pos >= 0 else 0


def installed(files: dict) -> list[tuple[str, str, str, str, int]]:
    """(ecosystem, name, version, path, line) for each package installed in a node_modules folder of the tree."""
    out = []
    for rel, f in files.items():
        if f.text is None or "!/" in rel or not _NODE_MODULES_MANIFEST.search(rel):
            continue
        try:
            data = json.loads(f.text)
        except (ValueError, RecursionError):
            continue
        if isinstance(data, dict) and isinstance(data.get("name"), str) and isinstance(data.get("version"), str):
            out.append(("npm", data["name"], data["version"], rel, _line(f.text, '"version"')))
    return out


def manifest_pins(path: str, text: str) -> list[tuple[str, str, str, str, int]]:
    """(ecosystem, name, version, path, line) for the exact versions a package.json, a requirements file or a lockfile
    pins. Text that is not a whole package.json (an edit's new lines) is read pair by pair."""
    from .lockfiles import _numbered, pins_in

    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    out = [(eco, pkg, version, path, line) for eco, pkg, version, line in pins_in(name, text)]
    if name == "package.json":
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            data = None
        pairs = list(_numbered(_JSON_PAIR, text[:2_000_000]))  # lines counted once, not once per dependency
        if isinstance(data, dict):
            first: dict[str, int] = {}
            for m, line in pairs:
                first.setdefault(m.group(1), line)
            for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides",
                            "resolutions"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    out += [("npm", str(k), str(v), path, first.get(str(k), 0)) for k, v in deps.items()
                            if isinstance(v, str) and exact(v)]
        else:
            out += [("npm", m.group(1), m.group(2), path, line) for m, line in pairs if exact(m.group(2))]
    return out
