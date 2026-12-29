"""The report as one page for a browser: to read at leisure, to keep, or to send to somebody who has to decide.

One file with nothing around it. It holds no script and loads nothing, and its own policy forbids both, because it quotes files that may
have been written to do harm: whatever stands in them is text here. For the same reason no path is a link: a click must not open the file.
"""
from __future__ import annotations

import base64
import hashlib
import re
import time
from html import escape as e
from urllib.parse import quote

from . import __version__
from .model import Report, shown
from .outline import Group, Outline, Place, Section, Start, next_steps, outline

RULES_AT = "https://github.com/ji-hun-git/agent-white-hat/blob/main/docs/rules.md#"
OPEN = 5  # places of a finding that show without a click
HAT = ('<svg xmlns="http://www.w3.org/2000/svg" width="30" height="30" viewBox="0 0 64 64" aria-hidden="true"><rect class="tile" width="64" height="64" rx="14" fill="#13213c"/>'
       '<path d="M18.6 47.6 L21.4 25.4 C22.2 20.4 25.6 18.2 29.2 19.4 L32 20.8 L34.8 19.4 C38.4 18.2 41.8 20.4 42.6 25.4 L45.4 47.6 Z" fill="#fff"/>'
       '<rect class="tile" x="16" y="36.6" width="32" height="4" fill="#13213c"/>'
       '<path d="M5.6 41.6 C13.8 45.6 22.8 46.8 32 46.8 C41.2 46.8 50.2 45.6 58.4 41.6 C60.2 40.8 61.4 42.8 59.8 44.2 C51.8 50.8 42 53.2 32 53.2 '
       'C22 53.2 12.2 50.8 4.2 44.2 C2.6 42.8 3.8 40.8 5.6 41.6 Z" fill="#fff"/></svg>')
STYLE = """
:root{color-scheme:light dark;--paper:#fff;--ink:#13213c;--soft:#59636e;--line:#d1d9e0;--panel:#f6f8fa;--mark:#ffe45e;--on-mark:#13213c;--tile:#13213c;
--pass:#12805c;--on-pass:#fff;--warn:#b8800a;--on-warn:#13213c;--block:#bb3a32;--on-block:#fff;--rest:#8c959f;--on-rest:#13213c;--serious:#bb3a32;--careful:#8a5f00;--link:#1b6ac9}
@media (prefers-color-scheme:dark){:root{--paper:#0d1117;--ink:#e6edf3;--soft:#9198a1;--line:#3d444d;--panel:#151b23;--mark:#e8c547;--on-mark:#0d1117;--tile:#1d2d4d;
--pass:#1f9a72;--on-pass:#0d1117;--warn:#c08a10;--on-warn:#0d1117;--rest:#6e7681;--on-rest:#fff;--serious:#f0716a;--careful:#dba42a;--link:#5aa3f0}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 "Instrument Sans",-apple-system,"Segoe UI",system-ui,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;word-break:keep-all;overflow-wrap:anywhere}
main{max-width:900px;margin:0 auto;padding:32px 24px 56px}
header{display:flex;align-items:center;gap:10px;color:var(--soft);font-size:15px}
header b{color:var(--ink);font-weight:600}header time{margin-left:auto}
.tile{fill:var(--tile)}
h1{font-size:30px;line-height:1.25;font-weight:650;letter-spacing:-.01em;margin:14px 0 18px;text-wrap:balance}
h1 span,.word{display:inline-block;max-width:100%}
h2{font-size:20px;line-height:1.3;font-weight:650;margin:44px 0 10px}
h3{font-size:16.5px;line-height:1.4;font-weight:650;margin:0 0 8px}
p{margin:0 0 8px}
code,pre{font-family:"IBM Plex Mono",ui-monospace,"Cascadia Mono",Consolas,Menlo,"D2Coding","Malgun Gothic","Apple SD Gothic Neo",monospace;font-size:14px}
pre{margin:4px 0 12px;padding:9px 12px;background:var(--panel);border:1px solid var(--line);border-radius:6px;white-space:pre-wrap;word-break:normal;overflow-wrap:anywhere;line-height:1.5}
mark{background:var(--mark);color:var(--on-mark);padding:2px 0;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.verdict{display:inline-block;margin:34px 0 0;padding:3px 12px;border-radius:5px;font-weight:700;font-size:17px;letter-spacing:.02em}
.pass{background:var(--pass);color:var(--on-pass)}.warn{background:var(--warn);color:var(--on-warn)}
.block{background:var(--block);color:var(--on-block)}.incomplete{background:var(--rest);color:var(--on-rest)}
.target{font-size:17px}.target b{font-weight:650;margin-right:10px}.target code{font-size:16px;font-weight:600;margin-right:10px}
.one{display:grid;grid-template-columns:112px minmax(0,1fr);gap:0 20px;padding:20px 0 10px;border-top:1px solid var(--line)}
.one>div:first-child{font-weight:650}.one a{display:block;font-weight:400;font-size:13.5px;margin-top:3px}
.critical,.high{color:var(--serious)}.medium{color:var(--careful)}.low,.info,.quiet{color:var(--soft)}
a{color:var(--link)}.one a{color:var(--soft)}
.where{margin:0}.where code{font-weight:600;margin-right:8px}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 14px;margin:12px 0 8px}
dt{color:var(--soft)}dd{margin:0}
ul{margin:0;padding-left:20px}li{margin:0 0 10px}li pre{margin:6px 0 0}
table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:15px}th:first-child{width:25%}th:last-child{width:44%}th{text-align:left;font-weight:500;color:var(--soft);padding:0 16px 6px 0}
td{border-top:1px solid var(--line);padding:9px 16px 9px 0;vertical-align:top}td p{margin:0 0 4px}td .cmd{color:var(--soft)}
details{margin:6px 0 10px}summary{cursor:pointer;color:var(--soft)}
.small{border-top:1px solid var(--line);margin:0;padding:9px 0}.small summary{color:var(--ink)}.small summary span{color:var(--soft);margin-left:8px;font-size:15px}
.small .places{padding:8px 0 4px 20px}
footer{margin-top:52px;padding-top:14px;border-top:1px solid var(--line);color:var(--soft);font-size:14px}
@media (max-width:640px){main{padding:20px 16px 40px}h1{font-size:24px}.one{grid-template-columns:1fr;gap:6px}.one a{display:inline;margin-left:10px}table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:0 0 6px}tr{display:block;border-top:1px solid var(--line);padding:10px 0}}
@media print{main{max-width:none;padding:0}.one,tr{break-inside:avoid}details::details-content{content-visibility:visible;height:auto}.verdict,mark,.tile{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""
TEXT = {
    "en": {"title": "{verdict}: {target}", "what": "What", "when": "When", "where": "Where, and what it starts", "more": "{n} more places", "one_more": "1 more place",
           "places": "{n} places", "one_place": "1 place", "explained": "Why, and what to do",
           "foot": "Read in {seconds} s by agent-white-hat {version}. The boxes quote the checked files: they are evidence, not advice. This page runs nothing and loads nothing."},
    "ko": {"title": "{verdict}: {target}", "what": "무엇이", "when": "언제", "where": "어디에 있고 무엇을 시작하는지", "more": "{n}곳 더 보기", "one_more": "1곳 더 보기",
           "places": "{n}곳", "one_place": "1곳", "explained": "이유와 할 일",
           "foot": "agent-white-hat {version}이 {seconds}초 동안 읽었습니다. 상자 안의 글은 검사한 파일에서 옮긴 것으로, 증거이지 안내가 아닙니다. 이 페이지는 아무것도 실행하거나 불러오지 않습니다."},
}


def prose(text: str) -> str:
    """A sentence of this program's own, in which a command between backticks looks like one. Backticks that belong to what is said, as in !`...`, stay."""
    return re.sub(r"(?<![\w!`])`([^\s`](?:[^`\n]{0,200}[^\s`])?)`(?![A-Za-z0-9`])", r"<code>\1</code>", e(text))


def _command(text: str) -> str:
    """A command to type: a line ends between two words of it, never behind the dashes of an option."""
    return "<pre>" + " ".join(f'<span class="word">{e(word)}</span>' for word in text.split(" ")) + "</pre>"


def _place(p: Place, told: set | None = None) -> str:
    quoted = f"<mark>{e(p.evidence)}</mark>" if p.marked else e(p.evidence)
    again = told is not None and (p.where, p.evidence) in told  # two rules about one line: the line is quoted once
    if told is not None:
        told.add((p.where, p.evidence))
    return f'<p class="where"><code>{e(p.where)}</code>{e(p.message)}</p>' + (f"<pre>{quoted}</pre>" if p.evidence and not again else "")


def _explained(g: Group, o: Outline) -> str:
    said = "".join(f"<dt>{e(label)}</dt><dd>{prose(text)}</dd>" for label, text in ((o.words["why"], g.why), (o.words["fix"], g.fix)) if text)
    return f"<dl>{said}</dl>" if said else ""


def _finding(g: Group, o: Outline, t: dict, decided: bool, told: set) -> str:
    words = o.words
    few, rest = [_place(p, told) for p in g.places[:OPEN]], [_place(p) for p in g.places[OPEN:]]
    more = f"<details><summary>{e(t['one_more'] if len(rest) == 1 else t['more'].format(n=f'{len(rest):,}'))}</summary>{''.join(rest)}</details>" if rest else ""
    said = _explained(g, o)
    if said and not decided:  # what did not decide the verdict explains itself when it is asked to
        said = f"<details><summary>{e(t['explained'])}</summary>{said}</details>"
    return (f'<section class="one"><div class="{e(g.severity)}">{e(words[g.severity].capitalize())}<a href="{RULES_AT}{e(g.rule.lower())}" rel="noreferrer">{e(g.rule)}</a></div>'
            f"<div><h3>{e(g.title)}</h3>{''.join(few)}{more}{said}</div></section>")


def _small(g: Group, o: Outline, t: dict) -> str:
    count = t["one_place"] if len(g.places) == 1 else t["places"].format(n=f"{len(g.places):,}")
    return (f'<details class="small"><summary>{e(g.title)}<span>{e(count)}, {e(g.rule)}</span></summary><div class="places">{"".join(map(_place, g.places))}{_explained(g, o)}</div></details>')


def _starts(starts: list[Start], t: dict) -> str:
    rows = []
    for s in starts:
        there = [f'<p><code>{e(p.where)}</code>' + (f'<br><code class="cmd">{e(p.evidence)}</code>' if p.evidence else "") + "</p>" for p in s.places]
        rest = f"<details><summary>{e(t['one_more'] if len(there) == OPEN + 1 else t['more'].format(n=len(there) - OPEN))}</summary>{''.join(there[OPEN:])}</details>" if len(there) > OPEN else ""
        rows.append(f"<tr><td>{e(s.kind)}</td><td>{e(s.trigger)}</td><td>{''.join(there[:OPEN])}{rest}</td></tr>")
    return f"<table><thead><tr><th>{e(t['what'])}</th><th>{e(t['when'])}</th><th>{e(t['where'])}</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"


def _section(s: Section) -> str:
    rows = "".join("<li>" + (f'<b class="{e(r.mark[0])}">{e(r.mark[1])}</b> ' if r.mark[1] else "") + (f"<code>{e(r.name)}</code> " if r.name else "") + e(r.said)
                   + (f"<pre>{e(r.quoted)}</pre>" if r.quoted else "") + "</li>" for r in s.rows)
    return (f"<p>{e(s.intro)}</p>" if s.intro else "") + f"<ul>{rows}</ul>" + (f"<p>{e(s.end)}</p>" if s.end else "")


def document(language: str, title: str, verdict: str, label: str, sentence: str, about: str, body: str, foot: str, style: str = "") -> str:
    """A whole page around a body: whose it is, the answer in one word and one sentence, and what it is about. The texts are plain, `about` and `body` are HTML."""
    style, title, label, sentence, foot = STYLE + style, shown(title), shown(label), shown(sentence), shown(foot)
    allowed = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    now = time.strftime("%Y-%m-%d %H:%M")
    said = " ".join(f"<span>{e(x)}</span>" for x in re.split(r"(?<=[.!?]) ", sentence))  # a line of the headline ends with a sentence where both fit
    return (f'<!DOCTYPE html>\n<html lang="{language}"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'sha256-{allowed}\'; img-src data:; base-uri \'none\'; form-action \'none\'">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer">'
            f'<link rel="icon" href="data:image/svg+xml,{quote(HAT)}">'
            f"<title>{e(title)}</title><style>{style}</style></head><body><main>"
            f"<header>{HAT}<b>agent-white-hat</b><time>{now}</time></header>"
            f'<p class="verdict {e(verdict)}">{e(label)}</p><h1>{said}</h1><p class="target">{about}</p>'
            f"{body}<footer>{e(foot)}</footer></main></body></html>\n")


def page(report: Report, lang: str = "en", subject: str = "scan", sections: tuple[Section, ...] = ()) -> str:
    o = outline(report, lang, subject)
    t, words, out, told = TEXT[o.lang], o.words, [], set()

    def section(title: str, body: str) -> None:
        out.append(f"<h2>{e(title)}</h2>{body}")

    steps = "".join(f"<li>{prose(said)}{_command(command) if command else ''}</li>" for said, command in next_steps(report, o.lang, subject, sections))
    unread = "<ul>" + "".join(f"<li>{e(x)}</li>" for x in o.unread) + "</ul>"
    if o.unread and o.verdict == "incomplete":  # then this is what decided
        section(words["unread"], unread)
    if o.decided:
        section(o.heading, "".join(_finding(g, o, t, True, told) for g in o.decided))
    section(words["next"], f"<ul>{steps}</ul>")
    if o.also:
        section(words["also"], "".join(_finding(g, o, t, False, told) for g in o.also))
    if o.unread and o.verdict != "incomplete":
        section(words["unread"], unread)
    for s in sections:
        section(s.title, _section(s))
    if o.starts:
        section(words["starts"], _starts(o.starts, t))
    if o.review:
        section(words["review"], f"<p>{e(o.review[0])}</p><ul>" + "".join(f"<li>{e(x)}</li>" for x in o.review[1]) + "</ul>")
    if o.small:
        section(words["small"], "".join(_small(g, o, t) for g in o.small))
    if o.beside:
        section(words["beside"], "<dl>" + "".join(f"<dt>{e(name)}</dt><dd>{e(said)}</dd>" for name, said in o.beside) + "</dl>")
    if o.left_out:
        section(words["left_out"], "<ul>" + "".join(f"<li><code>{e(x)}</code></li>" for x in o.left_out) + "</ul>")
    found = ", ".join(f'<span class="word">{e(x)}</span>' for x in o.found.split(", "))
    about = f"<b>{e(o.target)}</b>" if subject == "computer" else f"<code>{e(o.target)}</code>"
    return document(o.lang, t["title"].format(verdict=o.label, target=o.target), o.verdict, o.label, o.sentence, about + found, "".join(out),
                    t["foot"].format(seconds=o.seconds, version=__version__))
