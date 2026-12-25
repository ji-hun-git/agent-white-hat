"""Real incidents: what happened, how it reached people, what agent-white-hat checks for, the traces it leaves on a
computer, and what to do about it, in order.

The catalog is data (data/incidents.json). checkup looks for the traces, `pah incident` shows an incident with its
response, the MCP server answers lookups, and docs/incidents.md is generated from it. Every incident cites its sources;
tests check that its rules exist, that its trap repositories are caught by those rules and that every step resolves.
"""
from __future__ import annotations

import fnmatch
import itertools
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

from .text import decode_bytes, in_comment

DATA = Path(__file__).resolve().parent / "data" / "incidents.json"
KINDS = ("repository", "package", "extension", "skill", "mcp", "ci", "install-page", "instruction-file", "agent-flaw",
         "stealer", "malware", "model")
SEVERITIES = ("critical", "high", "medium")


@dataclass(frozen=True)
class Trace:
    """Something an incident leaves on a computer: a file or folder (path), a file whose name starts a certain way
    (a * in the last part of the path), or a line in a file (match, a regular expression)."""

    path: str
    what: str
    severity: str = "critical"
    match: str = ""


@dataclass(frozen=True)
class Incident:
    id: str
    name: str
    when: str  # YYYY-MM, or YYYY when the month is not known
    kind: str
    summary: str
    entry: tuple[str, ...]  # how it got in and what ran
    rules: tuple[str, ...]  # rules that report it in a repository, package, skill or command
    cases: tuple[str, ...]  # TrapRepo cases built on it
    traces: tuple[Trace, ...]
    respond: tuple[str, ...]  # in order; "@name" is a shared step
    refs: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "when": self.when, "kind": self.kind, "summary": self.summary,
                "entry": list(self.entry), "rules": list(self.rules), "cases": list(self.cases),
                "traces": [{"path": t.path, "what": t.what, "severity": t.severity, **({"match": t.match} if t.match
                                                                                        else {})} for t in self.traces],
                "respond": playbook(self), "refs": list(self.refs)}


@lru_cache(maxsize=1)
def _data() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def steps() -> dict[str, str]:
    """Response steps shared by several incidents."""
    return dict(_data()["steps"])


@lru_cache(maxsize=1)
def catalog() -> tuple[Incident, ...]:
    """Every incident, newest first."""
    out = []
    for d in _data()["incidents"]:
        out.append(Incident(d["id"], d["name"], d["when"], d["kind"], d["summary"], tuple(d.get("entry", ())),
                            tuple(d.get("rules", ())), tuple(d.get("cases", ())),
                            tuple(Trace(**t) for t in d.get("traces", ())), tuple(d.get("respond", ())),
                            tuple(d.get("refs", ()))))
    return tuple(sorted(out, key=lambda i: (i.when, i.id), reverse=True))


@lru_cache(maxsize=4)
def _words(lang: str) -> dict:
    """The texts of the catalogue in another language than it is written in."""
    return {"steps": {}, "incidents": {}} if lang == "en" else json.loads(DATA.with_name(f"incidents.{lang}.json").read_text(encoding="utf-8"))


def in_words(incident: Incident, lang: str = "en") -> Incident:
    """The same incident, told in the reader's language."""
    there = _words(lang)["incidents"].get(incident.id)
    if not there:
        return incident
    return replace(incident, name=there["name"], summary=there["summary"], entry=tuple(there["entry"]), respond=tuple(there["respond"]),
                   traces=tuple(replace(t, what=what) for t, what in zip(incident.traces, there["traces"], strict=True)))


def get(incident_id: str) -> Incident | None:
    return next((i for i in catalog() if i.id == incident_id.strip().lower()), None)


def search(text: str) -> list[Incident]:
    """Incidents whose id, name, summary, entry, rules or cases mention every word of text."""
    words = text.lower().split()
    found = []
    for i in catalog():
        ko = in_words(i, "ko")
        hay = " ".join((i.id, i.name, i.kind, i.summary, *i.entry, *i.rules, *i.cases, ko.name, ko.summary, *ko.entry)).lower()
        if all(w in hay for w in words):
            found.append(i)
    return found


def for_rule(rule_id: str) -> list[Incident]:
    return [i for i in catalog() if rule_id in i.rules]


def playbook(incident: Incident, lang: str = "en") -> list[str]:
    """The response in order, with shared steps written out, also behind words of its own ("If it already ran: @contain")."""
    shared = {**steps(), **_words(lang)["steps"]}
    return [re.sub(r"@([a-z-]+)$", lambda m: shared.get(m.group(1), m.group()), s) for s in in_words(incident, lang).respond]


# --------------------------------------------------------------------------------------------- traces on this machine


def expand(path: str) -> Path | None:
    """Where a trace path is on this computer; None when it cannot exist on this operating system.

    ~/ is the home folder; {temp} the temporary folder; {localappdata}, {appdata} and {programdata} the Windows
    folders of those names; /... a Unix path; C:/... a Windows path.
    """
    win = sys.platform == "win32"
    home = Path.home()
    if path.startswith("~/"):
        return home / path[2:]
    m = re.match(r"\{(\w+)\}/(.*)$", path)
    if m:
        base, rest = m.group(1), m.group(2)
        if base == "temp":
            return Path(tempfile.gettempdir()) / rest
        if not win:
            return None
        folder = {"localappdata": os.environ.get("LOCALAPPDATA") or str(home / "AppData" / "Local"),
                  "appdata": os.environ.get("APPDATA") or str(home / "AppData" / "Roaming"),
                  "programdata": os.environ.get("ProgramData") or "C:/ProgramData"}.get(base)
        return Path(folder) / rest if folder else None
    if path.startswith("/"):
        return None if win else Path(path)
    if re.match(r"[A-Za-z]:/", path):
        return Path(path) if win else None
    return None


def _named(path: Path) -> str:
    """The path as a trace names it, with nothing in it that would be read as a pattern."""
    return "~/" + path.relative_to(Path.home()).as_posix() if path.is_relative_to(Path.home()) else path.as_posix()


def present(trace: Trace) -> list[Path]:
    """Where this trace is found on this computer (read-only)."""
    p = expand(trace.path)
    if p is None:
        return []
    try:
        if trace.match and any(c in trace.path for c in "*?["):  # a folder with a version in its name
            fixed = next(q for q in p.parents if not any(c in str(q) for c in "*?["))
            return [f for found in itertools.islice(fixed.glob(p.relative_to(fixed).as_posix()), 20) if found.is_file() for f in present(replace(trace, path=_named(found)))][:3]
        if trace.match:
            text = decode_bytes(p.read_bytes()) or "" if p.is_file() else ""
            # `# do not use aiok.me, it is a fake relay` is a note about the incident, not a trace of it
            return [p] if any(not in_comment(text, m.start(), p.name) for m in itertools.islice(re.finditer(trace.match, text, re.M), 200)) else []
        if any(c in p.name for c in "*?["):
            return sorted(Path(e.path) for e in os.scandir(p.parent) if fnmatch.fnmatch(e.name, p.name))[:3]
        return [p] if os.path.lexists(p) else []
    except OSError:
        return []


def found(incidents: list[Incident] | tuple[Incident, ...] | None = None) -> list[tuple[Incident, Trace, Path]]:
    """Every trace of the given incidents (all by default) present on this computer."""
    return [(i, t, p) for i in (catalog() if incidents is None else incidents) for t in i.traces for p in present(t)]


# --------------------------------------------------------------------------------------------- rendering


_HEADS = {
    "en": {"entry": "How it got in", "checks": "What agent-white-hat checks", "traces": "Traces it leaves on a computer", "found": "Found on this computer", "todo": "What to do, in order", "refs": "Sources"},
    "ko": {"entry": "어떻게 들어왔나", "checks": "agent-white-hat이 확인하는 것", "traces": "컴퓨터에 남기는 흔적", "found": "이 컴퓨터에서 찾은 것", "todo": "할 일, 순서대로", "refs": "출처"},
}
_KINDS = {
    "repository": ("repository", "레포지토리"), "package": ("package", "패키지"), "extension": ("editor extension", "편집기 확장"), "skill": ("skill", "스킬"),
    "mcp": ("MCP server", "MCP 서버"), "ci": ("CI pipeline", "CI 파이프라인"), "install-page": ("install page", "설치 페이지"), "instruction-file": ("instruction file", "지시 파일"),
    "agent-flaw": ("flaw in an agent", "에이전트의 결함"), "stealer": ("infostealer", "인포스틸러"), "malware": ("malware", "악성코드"), "model": ("AI model", "AI 모델"),
}


def text(incident: Incident, located: list[tuple[Trace, Path]] | None = None, lang: str = "en", look=None) -> str:
    """One incident for people: what happened, how it got in, what is checked, traces, what to do, sources."""
    from .lang import of_rule
    from .model import RULES
    from .screen import Look, at_home

    i, head, look = in_words(incident, lang), _HEADS[lang], look or Look()
    out = [*look.flow([("strong", i.name)]), look.ink("quiet", f"{i.when}, {_KINDS.get(i.kind, (i.kind,) * 2)[lang == 'ko']}"), "", *look.flow(i.summary, "  ")]

    def section(name: str, lines: list[list[str]], style: str = "strong") -> None:
        if lines:
            out.extend(["", *look.flow([(style, head[name])]), "", *(x for some in lines for x in some)])

    section("entry", [look.flow(e, "  - ", "    ") for e in i.entry])
    section("checks", [look.between([("", of_rule(r, lang)[0])], r, "  ") for r in i.rules if r in RULES])
    section("traces", [look.flow([("strong", t.path), ("", t.what)], "  ", "    ") for t in i.traces if not located])
    what = dict(zip(incident.traces, i.traces, strict=True))
    section("found", [look.flow([("strong", at_home(p)), ("", what.get(t, t).what)], "  ", "    ") for t, p in located or ()], "critical")
    section("todo", [look.flow(s, f"  {n}. ", "     ") for n, s in enumerate(playbook(incident, lang), 1)])
    section("refs", [[f"  {r}"] for r in i.refs])
    return "\n".join(line.rstrip() for line in out)


def table(lang: str = "en", look=None) -> str:
    """Every incident on one line each."""
    from .screen import Look

    look = look or Look()
    rows = [in_words(i, lang) for i in catalog()]
    w = max(len(i.id) for i in rows)
    return "\n".join(line for i in rows for line in look.flow([("", i.name)], f"{look.ink('quiet', i.when)}  {i.id.ljust(w)}  "))


def markdown() -> str:
    """docs/incidents.md"""
    from .model import every_rule

    rules = every_rule()  # the titles, whichever modules this process has loaded

    def cell(s: str) -> str:
        return s.replace("|", "\\|")

    out = ["# Incidents", "",
           "Real attacks on people who use AI agents, and what to do about each one: how it got in, which rules and trap",
           "repositories cover it, what it leaves on a computer (`pah incident check` looks for these, and so does",
           "`pah checkup`), and the response in order. Generated from [pah/data/incidents.json](../pah/data/incidents.json)",
           "by `pah incident list --markdown`.", "",
           "| When | Incident | Kind | Caught by | Traces |", "| --- | --- | --- | --- | --- |"]
    for i in catalog():
        out.append(f"| {i.when} | [{cell(i.name)}](#{i.id}) | {i.kind} | {', '.join(i.rules) or '-'} | "
                   f"{len(i.traces) or '-'} |")
    for i in catalog():
        out += ["", f'<a id="{i.id}"></a>', f"## {i.name}", "", f"*{i.when}, {i.kind}.* {i.summary}"]
        if i.entry:
            out += ["", "**How it got in**", ""] + [f"- {e}" for e in i.entry]
        if i.rules or i.cases:
            out += ["", "**What agent-white-hat checks**", ""]
            out += [f"- [{r}](rules.md) {rules[r].title if r in rules else ''}".rstrip() for r in i.rules]
            if i.cases:
                out.append("- Trap repositories: " + ", ".join(f"`{c}`" for c in i.cases))
        if i.traces:
            out += ["", f"**Traces on a computer** (`pah incident check {i.id}`)", ""]
            out += [f"- `{t.path}`" + (f" containing `{t.match}`" if t.match else "") + f": {t.what}" for t in i.traces]
        out += ["", "**What to do, in order**", ""] + [f"{n}. {s}" for n, s in enumerate(playbook(i), 1)]
        out += ["", "**Sources:** " + ", ".join(f"<{r}>" for r in i.refs)]
    return "\n".join(out) + "\n"
