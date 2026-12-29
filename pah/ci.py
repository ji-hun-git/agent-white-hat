"""GitHub Actions output for a scan: workflow annotations, step outputs and a job summary.

Annotations put high and critical findings (errors) and medium ones (warnings) on the lines they are about, in the
pull request's diff. GitHub shows at most ten of each kind per step, so the job summary tells the whole report, in the
order in which the terminal and the page tell it (outline.py).
"""
from __future__ import annotations

import html
import os
import re
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .lang import of_message, of_rule
from .model import Report, shown
from .outline import WORDS, Group, outline
from .report import HOMEPAGE, more_places

PER_KIND = 10  # GitHub keeps ten error and ten warning annotations per step
SIZES = (10, 60), (3, 30), (1, 10)  # places of one rule and rows of a list that the summary names: the first pair with which it is
LARGEST = 1_000_000  # bytes. GitHub drops a longer summary as a whole, and whoever wrote the files must not be able to bring that about
LEVEL = {"critical": "error", "high": "error", "medium": "warning"}
TEXT = {
    "en": {"what": "What", "when": "When", "where": "Where, and what it starts", "explained": "Why, and what to do", "rest": "and {n} more", "here": "This repository:",
           "foot": "Read in {seconds} s by agent-white-hat {version}. Names and lines of code are quoted from the checked files: they are evidence, not advice."},
    "ko": {"what": "무엇이", "when": "언제", "where": "어디에 있고 무엇을 시작하는지", "explained": "이유와 할 일", "rest": "그리고 {n}개 더", "here": "이 레포지토리:",
           "foot": "agent-white-hat {version}이 {seconds}초 동안 읽었습니다. 파일 이름과 코드 줄은 검사한 파일에서 옮긴 것으로, 증거이지 안내가 아닙니다."},
}


def no_commands(text: str) -> str:
    """The same text with nothing in it that the runner takes for a command: `::name::` at the start of a line, `##[name]` anywhere."""
    return re.sub(r"(?m)^([^\S\n]*):(?=:)", r"\1: ", re.sub(r"##(?=\[)", "# #", text))


def _data(text: str) -> str:
    """Escape a workflow-command message."""
    return re.sub(r"##(?=\[)", "# #", text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _prop(text: str) -> str:
    """Escape a workflow-command property (file, title)."""
    return _data(text).replace(":", "%3A").replace(",", "%2C")


def _cell(text: str) -> str:
    """Text for a Markdown table cell: nothing in it becomes HTML, a link, a mention or formatting."""
    plain = html.escape(shown(" ".join(str(text).split())))
    return re.sub(r"[|\[\]()`*_!@~\\]|(?<=[a-z]):(?=//)", lambda m: f"&#{ord(m.group())};", plain)


def _told(text: str) -> str:
    """A sentence of a rule, with the commands in it as code."""
    return re.sub("&#96;(.+?)&#96;", r"<code>\1</code>", _cell(text))


def workspace_prefix(target: str, workspace: str | None = None) -> str | None:
    """Path of the scanned folder relative to the checkout, so findings point at real files in the diff.

    None when the target is not inside the workspace (a git URL, an archive somewhere else).
    """
    try:
        path = Path(target).resolve()
        root = Path(workspace or os.environ.get("GITHUB_WORKSPACE") or os.getcwd()).resolve()
        if not path.exists():
            return None
        folder = path if path.is_dir() else path.parent
        rel = folder.relative_to(root).as_posix()
    except (OSError, ValueError):
        return None
    return "" if rel == "." else rel


def _where(prefix: str | None, path: str) -> str | None:
    if prefix is None or "!/" in path:  # inside an archive: no file in the checkout to point at
        return None
    return f"{prefix}/{path}" if prefix else path


def annotations(report: Report, prefix: str | None, lang: str = "en") -> list[str]:
    shown, words = {"error": 0, "warning": 0}, WORDS[lang]
    out = []
    for f in report.sorted_findings():
        level = LEVEL.get(f.severity)
        if not level or shown[level] >= PER_KIND:
            continue
        shown[level] += 1
        title, why, _ = of_rule(f.rule, lang)
        props = [f"title={_prop(f'{f.rule} {title} ({words[f.severity]})')}"]
        where = _where(prefix, f.path)
        if where:
            props.insert(0, f"file={_prop(where)}")
            if f.line:
                props.insert(1, f"line={f.line}")
        message = of_message(f.message, lang) + (f"\n> {f.evidence}" if f.evidence else "") + f"\n{why}"
        out.append(f"::{level} {','.join(props)}::{_data(message)}")
    return out


def _place(where: str, prefix: str | None, code: str) -> str:
    """A place in the report, and where the checkout holds the file, a link to that line on GitHub."""
    path = _where(prefix, where)
    said = f"<code>{_cell(path or where)}</code>"
    if not code or path is None:
        return said
    file, _, line = path.rpartition(":")
    return f"[{said}]({code}/{quote(file)}#L{line})" if file and line.isdecimal() else f"[{said}]({code}/{quote(path)})"


def _rule(g: Group) -> str:
    return f"[{g.rule}]({HOMEPAGE}/blob/main/docs/rules.md#{g.rule.lower()})"


def _in_full(g: Group, words: dict, prefix: str | None, code: str, folded: str, most: int, told: set) -> list[str]:
    """One rule with its places, and why it matters: at hand where it decided, else (`folded` is what the fold says) one click away."""
    lines = [f"**{words[g.severity].capitalize()}: {_told(g.title)}** ({_rule(g)})", ""]
    for p in g.places[:most]:
        again = (p.where, p.evidence) in told  # two rules about one line: the line is quoted once
        lines.append(f"- {_place(p.where, prefix, code)} {_cell(p.message)}" + (f"<br><code>{_cell(p.evidence)}</code>" if p.evidence and not again else ""))
        told.add((p.where, p.evidence))
    if len(g.places) > most:
        lines.append(f"- {more_places(len(g.places) - most, words)}")
    said = "<br>".join(f"**{label}:** {_told(text)}" for label, text in ((words["why"], g.why), (words["fix"], g.fix)) if text)
    if said and folded:
        return [*lines, "", f"<details><summary>{folded}</summary>", "", said, "", "</details>", ""]
    return [*lines, "", said, ""]


def summary(report: Report, prefix: str | None, lang: str = "en", subject: str = "scan", code: str = "", most: int = 10, rows: int = 60) -> str:
    """The report as GitHub's Markdown. `code` is the address of the checked commit's files on GitHub, for links to their lines.
    `most` places of one rule and `rows` of a list are named, the rest is counted."""
    o = outline(report, lang, subject)
    words, t, told = o.words, TEXT[o.lang], set()
    about = t["here"] if prefix == "" else f"<code>{_cell(prefix or o.target)}</code>"
    out = [f"### agent-white-hat: {o.label}", "", f"**{o.sentence}**", "", f"{about} {_cell(o.found)}", ""]

    def rest(some: list) -> list[str]:
        return [t["rest"].format(n=f"{len(some) - rows:,}")] if len(some) > rows else []

    def unread() -> None:
        if o.unread:
            out.extend([f"#### {words['unread']}", "", *(f"- {x}" for x in [*map(_cell, o.unread[:rows]), *rest(o.unread)]), ""])

    if o.verdict == "incomplete":  # then this is what decided
        unread()
    for name, groups, folded in ((o.heading, o.decided, ""), (words["also"], o.also, t["explained"])):
        if groups:
            out += [f"#### {name}", ""]
            for g in groups[:rows]:
                out += _in_full(g, words, prefix, code, folded, most, told)
            out += [*rest(groups), ""]
    if o.verdict != "incomplete":
        unread()
    if o.starts:
        out += [f"#### {words['starts']}", "", f"| {t['what']} | {t['when']} | {t['where']} |", "| --- | --- | --- |"]
        for s in o.starts[:rows]:
            there = [_place(p.where, prefix, code) + (f"<br><code>{_cell(p.evidence)}</code>" if p.evidence else "") for p in s.places[:most]]
            if len(s.places) > most:
                there.append(more_places(len(s.places) - most, words))
            out.append(f"| {_cell(s.kind)} | {_cell(s.trigger)} | {'<br>'.join(there)} |")
        out += ["", *rest(o.starts), ""]
    if o.small:
        out += [f"<details><summary>{words['small']} ({len(o.small)})</summary>", ""]
        for g in o.small[:rows]:
            more = " " + more_places(len(g.places) - 1, words) if len(g.places) > 1 else ""
            out.append(f"- {_told(g.title)} ({_rule(g)}): {_place(g.places[0].where, prefix, code)}{more}")
        out += [*(f"- {x}" for x in rest(o.small)), "", "</details>", ""]
    return "\n".join([*out, f"<sub>{t['foot'].format(seconds=o.seconds, version=__version__)}</sub>"]) + "\n"


def github(report: Report, env: dict | None = None, prefix: str | None = None, lang: str = "en", subject: str = "scan") -> None:
    """Print annotations and write the step outputs and the job summary GitHub Actions provides files for."""
    env = os.environ if env is None else env
    if env.get("PAH_ANNOTATIONS", "true").strip().lower() != "false":
        for line in annotations(report, prefix, lang):
            print(line)
    counts = report.to_dict()["counts"]
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8", errors="backslashreplace") as fh:
            fh.write(f"verdict={report.verdict}\n")
            for sev in ("critical", "high", "medium", "low"):
                fh.write(f"{sev}={counts[sev]}\n")
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8", errors="backslashreplace") as fh:
            commit = [env.get(k, "") for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_SHA")]
            code = "{}/{}/blob/{}".format(*commit) if all(commit) else ""
            for most, rows in SIZES:
                text = summary(report, prefix, lang, subject, code, most, rows)
                if len(text.encode("utf-8", "backslashreplace")) < LARGEST:
                    break
            fh.write(text)
