"""Render a Report as text, JSON or SARIF 2.1.0."""
from __future__ import annotations

import json
import re
import sys

from . import __version__
from .model import RULES, SEVERITIES, Report
from .outline import WORDS, Group, Section, next_steps, outline
from .screen import Look, cells, in_color

HOMEPAGE = "https://github.com/ji-hun-git/agent-white-hat"
IN_FULL, PLACES, STARTS = 5, 3, 6  # what a report tells before it only counts: rules explained in full, places of each, kinds of code that runs on its own


def _tag(look: Look, words: dict, severity: str) -> str:
    """The severity in a column of its own, so that the eye runs down it."""
    said = words[severity].upper()
    return "  " + look.ink(severity, said) + " " * ((10 if said.isascii() else 6) - cells(said))


def _in_full(look: Look, words: dict, g: Group, most: int, told: set, explained: bool) -> list[str]:
    """One rule: what it is, where it was found and, where it counts, why it matters and what to do."""
    out = look.between([("strong", g.title)], g.rule, _tag(look, words, g.severity))
    under = " " * (12 if words["high"].isascii() else 8)
    for place in g.places[:most]:
        out += look.flow([("", place.where), ("", place.message)], under, under + "  ")
        if place.evidence and (place.where, place.evidence) not in told:  # two rules about one line: the line is quoted once
            out += look.code(place.evidence, under + look.ink("quiet", "│ "), "mark" if place.marked else "")
            told.add((place.where, place.evidence))
    if len(g.places) > most:
        out.append(under + look.ink("quiet", more_places(len(g.places) - most, words)))
    wide = max(cells(words["why"]), cells(words["fix"])) + 2
    for label, said in ((words["why"], g.why), (words["fix"], g.fix)) if explained else ():
        if said:
            out += look.flow(said, under + look.ink("quiet", label) + " " * (wide - cells(label)), under + " " * wide)
    return out


def more_places(n: int, words: dict) -> str:
    return f"그리고 {n:,}곳 더" if words is WORDS["ko"] else f"and {n:,} more place{'' if n == 1 else 's'}"


def _in_a_line(look: Look, words: dict, g: Group) -> list[str]:
    more = " " + more_places(len(g.places) - 1, words) if len(g.places) > 1 else ""
    return look.between([("", g.title), ("quiet", g.places[0].where + more)], g.rule, _tag(look, words, g.severity))


def text(report: Report, *, lang: str = "en", color: bool | None = None, limit: int = 60, verbose: bool = False, subject: str = "scan",
         look: Look | None = None, steps: bool = False, hints: bool = False, sections: tuple[Section, ...] = ()) -> str:
    """The report for a person at a terminal, or for an agent that reads it. `limit` is the most places it names, `sections` stand below the
    findings and `steps` adds what to do now."""
    look = look or Look(in_color(sys.stdout) if color is None else color)
    o = outline(report, lang, subject, verbose)
    words, told, cut = o.words, set(), False
    out = [*look.flow([(o.verdict, f" {o.label} "), ("said", o.sentence)]), "", *look.flow([("strong", o.target), ("", o.found)], "  ")]
    left = 10**9 if verbose else limit

    def heading(said: str) -> None:
        out.extend(("", *look.flow([("strong", said)]), ""))

    def listed(name: str, rows: list[str]) -> bool:
        """A list under a heading; True when it was cut short."""
        if not rows:
            return False
        heading(name)
        for row in rows if verbose else rows[:20]:
            out.extend(look.flow(row, "  ", "    "))
        if len(rows) > 20 and not verbose:
            out.append("  " + look.ink("quiet", more_places(len(rows) - 20, words)))
        return len(rows) > 20 and not verbose

    if o.verdict == "incomplete":  # then this is what decided
        cut |= listed(words["unread"], o.unread)
    for name, groups in ((o.heading, o.decided), (words["also"], o.also)):
        if not groups:
            continue
        heading(name)
        for n, g in enumerate(groups):
            most = len(g.places) if verbose else min(PLACES, max(1, left))
            if verbose or n < IN_FULL and left > 0:
                out += [*([""] if n else []), *_in_full(look, words, g, most, told, verbose or groups is o.decided)]
                cut |= len(g.places) > most
            else:
                out += [*([""] if n == IN_FULL else []), *_in_a_line(look, words, g)]
                cut = True
            left -= most
    if o.verdict != "incomplete":
        cut |= listed(words["unread"], o.unread)
    if o.starts:
        heading(words["starts"])
        for start in o.starts if verbose else o.starts[:STARTS]:
            most = len(start.places) if verbose else PLACES
            out += look.flow([("strong", start.kind), ("quiet", start.trigger)], "  ", "      ")
            for place in start.places[:most]:
                if place.evidence or place.where != start.kind:  # setup.py is what it is and where it is
                    out += look.flow([("", place.where), ("quiet", place.evidence)], "      ", "        ")
            if len(start.places) > most:
                out.append("      " + look.ink("quiet", more_places(len(start.places) - most, words)))
                cut = True
        if len(o.starts) > STARTS and not verbose:
            more = len(o.starts) - STARTS
            out.append("  " + look.ink("quiet", f"그리고 {more}가지 더" if o.lang == "ko" else f"and {more} more kind{'' if more == 1 else 's'}"))
            cut = True
    if o.small:
        heading(words["small"])
        for g in o.small:
            if verbose:
                out += _in_full(look, words, g, len(g.places), told, False)
            else:
                out += _in_a_line(look, words, g)
                cut |= len(g.places) > 1
    if o.review:
        heading(words["review"])
        for n, line in enumerate((o.review[0], *o.review[1])):
            out += look.flow(line, "  " if n == 0 else "    ")
    if o.beside:
        heading(words["beside"])
        for name, said in o.beside:
            out += look.flow([("strong", name), ("", said)], "  " if name else "    ", "    ")
    cut |= listed(words["left_out"], o.left_out)
    for s in sections:
        heading(s.title)
        out += look.flow(s.intro, "  ") if s.intro else []
        for row in s.rows:
            out += look.flow([row.mark, ("strong", row.name), ("", row.said)], "  - ", "    ")
            out += look.code(row.quoted, "    " + look.ink("quiet", "│ ")) if row.quoted else []
        out += ["", *look.flow(s.end, "  ")] if s.end else []
    if steps:
        heading(words["next"])
        for said, command in next_steps(report, o.lang, subject, sections):
            out += look.flow(said, "  - ", "    ")
            if command:
                out.append("      " + look.ink("strong", command))
    size = f"{o.seconds}초 걸림, " if o.lang == "ko" else f"{o.seconds} s, "
    tail = size + f"agent-white-hat {__version__}" + (". " + words["more_flag"] if cut and hints else "")
    out += ["", *look.flow([("quiet", tail)], "  ")]
    return "\n".join(line.rstrip() for line in out)


def as_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _sarif_text(text: str) -> str:
    """SARIF reads `[words](address)` in a message as a link, also in plain text; quoted code must not become one."""
    return re.sub(r"[\[\]\\]", lambda m: "\\" + m.group(), text)


def sarif(report: Report, base: str = "") -> str:
    """SARIF 2.1.0. `base` is the scanned folder's path inside the repository, so code scanning finds the files."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    used = sorted({f.rule for f in report.findings})
    rules = [{
        "id": rid, "name": RULES[rid].title,
        "shortDescription": {"text": RULES[rid].title}, "fullDescription": {"text": RULES[rid].why},
        "help": {"text": RULES[rid].fix or RULES[rid].why}, "helpUri": f"{HOMEPAGE}/blob/main/docs/rules.md#{rid.lower()}",
        "properties": {"tags": list(RULES[rid].attack) + list(RULES[rid].owasp)},
    } for rid in used]
    results = []
    for f in report.sorted_findings():
        path = f.path.split("!/")[0]
        loc = {"physicalLocation": {"artifactLocation": {"uri": f"{base}/{path}" if base else path}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": max(1, f.line)}
        results.append({"ruleId": f.rule, "level": level[f.severity],
                        "message": {"text": _sarif_text(f.message + (f" — {f.evidence}" if f.evidence else ""))},
                        "locations": [loc], "properties": {"severity": f.severity, "context": f.context}})
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "agent-white-hat", "version": __version__, "informationUri": HOMEPAGE,
                                         "rules": rules}},
                     "results": results,
                     "properties": {"verdict": report.verdict, "incomplete": report.incomplete}}]}
    return json.dumps(doc, indent=2, ensure_ascii=False)


def rules_markdown() -> str:
    lines = ["# Rules", "", "Every rule agent-white-hat reports, with the incident or study behind it.", "",
             "| Rule | What it means | ATT&CK | OWASP |", "| --- | --- | --- | --- |"]
    for rid in sorted(RULES):
        r = RULES[rid]
        lines.append(f"| <a id=\"{rid.lower()}\"></a>`{rid}` | **{r.title}.** {r.why} | {', '.join(r.attack)} | {', '.join(r.owasp)} |")
    lines += ["", "Severity depends on where a match is: code that runs on its own (hooks, install scripts, folder-open "
              "tasks and the files they run) is judged most strictly, then other code, configuration and documentation.",
              f"Severities: {', '.join(SEVERITIES)}. High or critical blocks; medium warns."]
    return "\n".join(lines) + "\n"
