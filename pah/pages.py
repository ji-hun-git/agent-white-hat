"""Pages for a browser that are no report: what an agent did, how this computer is protected, and the demonstration. In the frame and under
the rules of page.py: one file, no script, nothing loaded, and whatever an agent, a server or a file said stands there as text.
"""
from __future__ import annotations

import time
from html import escape

from . import __version__, lang, timeline
from .lang import of_rule, say
from .model import clip, shown
from .page import RULES_AT, document, prose
from .start import week
from .timeline import Reason, Step

REASONS = 2  # of one step that show without a click
SESSIONS = 12  # with their story on the page of this computer
STYLE = """
.steps{list-style:none;position:relative;margin:18px 0 0;padding:0 0 0 30px}
.steps:before{content:"";position:absolute;left:6px;top:10px;bottom:0;width:2px;background:var(--line)}
.steps>li{position:relative;margin:0;padding:0 0 10px;scroll-margin-top:16px}
.steps>li:before{content:"";position:absolute;left:-28px;top:8px;width:10px;height:10px;border-radius:50%;background:var(--rest);box-shadow:0 0 0 4px var(--paper)}
.steps>li.tells{padding:12px 0 18px}.steps>li.tells:before{content:none}
.n{position:absolute;left:-23px;top:12px;transform:translateX(-50%);min-width:24px;height:24px;padding:0 6px;border-radius:12px;text-align:center;font-size:12.5px;font-weight:700;line-height:24px;
font-variant-numeric:tabular-nums;background:var(--rest);color:var(--on-rest);box-shadow:0 0 0 4px var(--paper)}
.deny>.n{background:var(--block);color:var(--on-block)}.ask>.n,.found>.n{background:var(--warn);color:var(--on-warn)}
.steps>li:target .n{box-shadow:0 0 0 4px var(--mark)}
.steps p{margin:0 0 6px}.steps time{color:var(--soft);font-variant-numeric:tabular-nums;font-size:14px;margin-right:12px}.steps b{font-weight:650;margin-right:10px}
.steps code{overflow-wrap:anywhere}.steps pre{margin:6px 0 10px}.steps ul{margin:0 0 6px}.steps ul li{margin:0 0 3px}
.badge{display:inline-block;padding:1px 8px;border-radius:4px;font-weight:700;font-size:13px;letter-spacing:.02em}
.steps details{margin:0}.steps summary{font-size:15px}.steps summary span,.steps .rest span{margin-left:10px;font-size:14px}.steps .rest{color:var(--soft);font-size:15px}
.steps ol{list-style:none;margin:8px 0 0;padding:0}.steps ol li{margin:0;padding:3px 0}
.why{margin:0;padding:0;list-style:none}.steps .why li{margin:0 0 8px}.why b{display:block;margin:0}.why a{white-space:nowrap}.steps .why+details{margin:2px 0 0}.steps details>.why{margin-top:8px}
.gone{color:var(--serious)}
.state td:first-child{color:var(--soft);width:21%}.state td:last-child{width:auto}.state code{margin-left:12px;font-weight:600}
.week{display:flex;flex-wrap:wrap;gap:24px 56px;align-items:flex-end;margin:16px 0 6px}
.sums{display:block;margin:0}.sums div{display:flex;gap:10px;align-items:baseline;margin:0 0 6px}.sums dd{order:-1;font-size:28px;line-height:1.15;font-weight:650;font-variant-numeric:tabular-nums;min-width:64px;text-align:right;color:var(--ink)}
figure{margin:0}figcaption{display:flex;gap:18px;font-size:14px;color:var(--soft);margin:0 0 10px}figcaption span:before{content:"";display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:7px}
figcaption .a:before{background:var(--warn)}figcaption .d:before{background:var(--block)}
svg.days{display:block;max-width:100%;height:auto;overflow:visible}.days text{font:12.5px/1 "Instrument Sans",-apple-system,"Segoe UI",system-ui,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;fill:var(--soft);text-anchor:middle}
.days .cap{fill:var(--ink);font-weight:650;font-size:13px}.days line{stroke:var(--line);stroke-width:1}.days .d{fill:var(--block)}.days .a{fill:var(--warn)}.days .hit{fill:transparent}.days g:hover .hit{fill:var(--panel)}
.table th:first-child,.table td:first-child{width:34%}.table th:last-child{width:auto}.table{font-variant-numeric:tabular-nums}
.session>summary>span{display:inline-grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1.3fr) minmax(0,1.2fr) max-content;gap:0 18px;width:calc(100% - 22px);margin:0;vertical-align:baseline;color:var(--soft)}
.session>summary span{margin:0}.session>summary code{font-weight:600;color:var(--ink)}.session>summary .bad{color:var(--serious);margin-right:12px}.session>summary .ask{color:var(--careful);margin-right:12px}
.session>summary .at{font-variant-numeric:tabular-nums}.session .steps{margin:14px 0 6px}
@media (max-width:640px){.state td:first-child,.state td:last-child,.table td:first-child{width:auto}.session>summary>span{display:inline-block}.session>summary>span>*{margin-right:12px}}
"""


def e(text: str) -> str:
    """Text for a page, with whatever would not show, or would turn the letters around it, made visible."""
    return escape(shown(text))


def _word(text: str) -> str:
    return f'<span class="word">{e(text)}</span>'


def _sentence(text: str) -> str:
    """One of this program's own sentences at the beginning of a line. Findings stay as they are: they often begin with the name of a file."""
    return text[:1].upper() + text[1:] if lang.now() == "en" else text


def _clock(at: float, form: str = "%H:%M:%S") -> str:
    return time.strftime(form, time.localtime(at))


def _span(first: float, last: float) -> str:
    """From when to when, and the day only once."""
    day, until = _clock(first, "%Y-%m-%d %H:%M"), _clock(last, "%H:%M" if _clock(first, "%Y-%m-%d") == _clock(last, "%Y-%m-%d") else "%Y-%m-%d %H:%M")
    return day if day.endswith(until) else say(f"{day} to {until}", f"{day}~{until}")


def _steps_of(n: int) -> str:
    return say(f"{n:,} step{'' if n == 1 else 's'}", f"단계 {n:,}개")


def _link(n: int, at: str) -> str:
    return f'<a href="#{at}{n}">{e(say(f"step {n}", f"{n}단계"))}</a>'


def _plain(step: Step) -> str:
    return f'<p><time>{_clock(step.at)}</time><b>{e(step.tool)}</b><code>{e(clip(step.what, 300))}</code></p>'


def _reason(reason: Reason, at: str) -> str:
    title = of_rule(reason.rule, lang.now())[0] if reason.rule else ""
    said = reason.said
    rest = said[len(title):].lstrip(":, ") if title and said.startswith(title) else said
    link = f" {_link(reason.after, at)}" if reason.after else ""
    rule = f' <a class="quiet" href="{RULES_AT}{e(reason.rule.lower())}" rel="noreferrer">{e(reason.rule)}</a>' if reason.rule.startswith("PAH-") else ""
    return f"<li>{f'<b>{e(title)}</b>' if title else ''}{e(rest)}{link}{rule}</li>"


def _why(step: Step, at: str) -> str:
    rows = [_reason(reason, at) for reason in step.why]
    few, rest = rows[:REASONS], rows[REASONS:]
    return ((f'<ul class="why">{"".join(few)}</ul>' if few else "")
            + (f'<details><summary>{e(timeline.more_reasons(len(rest)))}</summary><ul class="why">{"".join(rest)}</ul></details>' if rest else ""))


def _step(step: Step, at: str, scene=None) -> str:
    said = f"<h3>{e(scene.said)}</h3>" + (f"<pre>{e(scene.quoted)}</pre>" if scene.quoted else "") if scene else ""
    if not step.tells and not scene:
        return f'<li id="{at}{step.n}">{_plain(step)}</li>'
    style, en, ko = timeline.MARKS.get(step.action, ("", "", ""))
    badge = f'<span class="badge {style}">{e(say(en, ko).strip())}</span>' if style else ""
    if step.found:
        from .demo import warned

        body = f"<p>{e(_sentence(step.what))}</p><ul>{''.join(f'<li>{e(x)}</li>' for x in step.found)}</ul>" + (f"<p>{e(warned())}</p>" if scene else "")
    else:
        body = f"<pre>{e(clip(step.what, 1200))}</pre>"
    kind = step.action if style else "found" if step.found else "before"
    return f'<li id="{at}{step.n}" class="tells {kind}"><span class="n">{step.n}</span>{said}<p><time>{_clock(step.at)}</time><b>{e(step.tool)}</b>{badge}</p>{body}{_why(step, at)}</li>'


def _story(steps: list[Step], at: str = "s", scenes: list = [], brief: bool = False) -> str:  # noqa: B006 (only read)
    """The steps down a line. at: how the steps of this story are called on the page, where it holds several. brief: of ordinary steps only their number."""
    out = []
    for item in timeline.folded(steps, 0, 0) if brief else steps if scenes else timeline.folded(steps):
        if isinstance(item, Step):
            out.append(_step(item, at, scenes[item.n - 1] if scenes else None))
            continue
        what, tools = e(timeline.ordinary(item)), e(timeline.tools_of(item))
        rows = "".join(f'<li id="{at}{s.n}">{_plain(s)}</li>' for s in item)
        out.append(f'<li class="rest">{what}<span>{tools}</span></li>' if brief else f"<li><details><summary>{what}<span>{tools}</span></summary><ol>{rows}</ol></details></li>")
    return f'<ol class="steps">{"".join(out)}</ol>'


def _advice(steps: list[Step]) -> str:
    """What to do about each step that was stopped or asked about: what the first of its rules says, since that is the one that tells the most. The stops
    first, and what holds for several steps once."""
    about: dict[str, list[int]] = {}
    for action in ("deny", "ask"):
        for step in steps:
            if step.action == action and (fix := next((of_rule(r.rule, lang.now())[2] for r in step.why if r.rule.startswith("PAH-")), "")):
                about.setdefault(fix, []).append(step.n)
    rows = "".join(f"<li>{prose(fix)} {', '.join(_link(n, 's') for n in sorted(there)[:4])}</li>" for fix, there in list(about.items())[:6])
    return f"<h2>{e(say('What to do now', '이제 할 일'))}</h2><ul>{rows}</ul>" if rows else ""


def cut(missing: int) -> str:
    return say(f"Something other than pah cut this record: {missing} step{' is' if missing == 1 else 's are'} missing, and nobody can say what {'it' if missing == 1 else 'they'} did.",
               f"pah가 아닌 무언가가 이 기록을 잘랐습니다. 단계 {missing}개가 없어졌고, 무엇을 한 단계인지 알 수 없습니다.")


def _kept() -> str:
    return say(f"From the records that agent-white-hat {__version__} keeps on this computer for seven days. What looks like a key was left out. This page runs nothing and loads nothing.",
               f"agent-white-hat {__version__}이 이 컴퓨터에 7일 동안 두는 기록에서 만들었습니다. 키처럼 보이는 것은 가렸습니다. 이 페이지는 아무것도 실행하거나 불러오지 않습니다.")


def session(events: list[dict], agent: str, folder: str, missing: int = 0) -> str:
    """The story of one session."""
    steps = timeline.told(events)
    stopped, asked = timeline.count(steps, "deny"), timeline.count(steps, "ask")
    verdict, label = (("block", say(f"{stopped:,} STOPPED", f"{stopped:,}개 막음")) if stopped else ("warn", say(f"{asked:,} ASKED ABOUT", f"{asked:,}개 물어봄")) if asked else
                      ("pass", say("NOTHING STOPPED", "막은 것 없음")))
    about = f"<code>{e(folder)}</code>" + ", ".join(map(_word, (agent, _steps_of(len(steps)), _span(steps[0].at, steps[-1].at))))
    body = (f'<p class="gone">{e(cut(missing))}</p>' if missing else "") + _advice(steps) + f"<h2>{e(say('Step by step', '단계별로'))}</h2>" + _story(steps)
    return document(lang.now(), say(f"{label}: a session in {folder}", f"{label}: {folder}의 세션"), verdict, label, " ".join(timeline.headline(steps)), about, body, _kept(), STYLE)


def demonstration(events: list[dict], scenes: list, title: str, result: str, note: str, then: str, command: str) -> str:
    """The attack of `pah demo`. scenes: what happens in each step (`said`), and what a person would not have seen of it (`quoted`)."""
    body = (f"<h2>{e(say('Step by step', '단계별로'))}</h2>{_story(timeline.told(events), scenes=scenes)}<h2>{e(then)}</h2><pre>{e(command)}</pre>")
    return document(lang.now(), title, "incomplete", say("DEMONSTRATION", "체험"), title, f"{e(result)}</p><p>{e(note)}", body,
                    say(f"Made by agent-white-hat {__version__}. This page runs nothing and loads nothing.", f"agent-white-hat {__version__}이 만들었습니다. 이 페이지는 아무것도 실행하거나 불러오지 않습니다."), STYLE)


def _days(events: list[dict], began: list[float]) -> list[tuple[float, int, int, int]]:
    """(when the day began, steps, asked about, stopped) for each day."""
    rows = [[at, 0, 0, 0] for at in began]
    for event in events:
        if row := next((row for row in reversed(rows) if row[0] <= float(event.get("t") or 0)), None):
            row[1] += 1
            row[2] += event.get("action") == "ask"
            row[3] += event.get("action") == "deny"
    return [tuple(row) for row in rows]


def _weekday(at: float) -> str:
    n = time.localtime(at).tm_wday
    return say(("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[n], "월화수목금토일"[n]) + f" {time.localtime(at).tm_mday}"


def _chart(days: list[tuple[float, int, int, int]]) -> str:
    """How often the guard stepped in on each day: a bar for the day, what was stopped at its foot and what was asked about on top of that."""
    wide, high, bar, top = 50, 112, 22, 20
    most = max(asked + stopped for _, _, asked, stopped in days)
    out = []
    for n, (at, steps, asked, stopped) in enumerate(days):
        x, y, parts = n * wide + (wide - bar) / 2, float(top + high), []
        tall = [max(3.0, high * part / most) if part else 0.0 for part in (stopped, asked)]
        for style, height, last in (("d", tall[0], not asked), ("a", tall[1], True)):
            if not height:
                continue
            gap = 2 if style == "a" and stopped else 0  # a strip of the page between two colours
            r = min(4.0, height) if last else 0.0  # only the end of a bar is round
            foot, head = y - gap, y - gap - height
            parts.append(f'<path class="{style}" d="M{x:g} {foot:.1f}V{head + r:.1f}Q{x:g} {head:.1f} {x + r:g} {head:.1f}H{x + bar - r:g}Q{x + bar:g} {head:.1f} {x + bar:g} {head + r:.1f}V{foot:.1f}Z"/>')
            y = head
        cap = f'<text class="cap" x="{n * wide + wide / 2:g}" y="{y - 6:.1f}">{asked + stopped:,}</text>' if asked + stopped else ""
        said = say(f"{_clock(at, '%Y-%m-%d')}: {_steps_of(steps)}, {stopped:,} stopped, {asked:,} asked about", f"{_clock(at, '%Y-%m-%d')}: 단계 {steps:,}개, 막음 {stopped:,}개, 물어봄 {asked:,}개")
        out.append(f'<g><title>{e(said)}</title><rect class="hit" x="{n * wide}" y="0" width="{wide}" height="{top + high}" rx="3"/>{"".join(parts)}{cap}'
                   f'<text x="{n * wide + wide / 2:g}" y="{top + high + 18}">{e(_weekday(at))}</text></g>')
    size = f"{wide * len(days)} {top + high + 24}"
    name = say("How often the guard stepped in, day by day", "가드가 날마다 몇 번 나섰는지")
    return (f'<figure><figcaption><span class="a">{e(say("asked about", "물어봄"))}</span><span class="d">{e(say("stopped", "막음"))}</span></figcaption>'
            f'<svg class="days" viewBox="0 0 {size}" width="{wide * len(days)}" height="{top + high + 24}" role="img" aria-label="{e(name)}">{"".join(out)}'
            f'<line x1="0" x2="{wide * len(days)}" y1="{top + high + .5}" y2="{top + high + .5}"/></svg></figure>')


def _week(days: list[tuple[float, int, int, int]]) -> str:
    steps, asked, stopped = (sum(day[n] for day in days) for n in (1, 2, 3))
    sums = "".join(f"<div><dt>{e(what)}</dt><dd>{n:,}</dd></div>" for what, n in ((say("steps checked", "확인한 단계"), steps), (say("stopped", "막은 단계"), stopped), (say("asked about", "먼저 물어본 단계"), asked)))
    head = "".join(f"<th>{e(x)}</th>" for x in (say("Day", "날짜"), say("Steps", "단계"), say("Asked about", "물어봄"), say("Stopped", "막음")))
    rows = "".join(f"<tr><td>{_clock(at, '%Y-%m-%d')}</td><td>{n:,}</td><td>{a:,}</td><td>{s:,}</td></tr>" for at, n, a, s in reversed(days))
    return (f'<div class="week"><dl class="sums">{sums}</dl>{_chart(days) if asked + stopped else ""}</div>'
            f'<details><summary>{e(say("As a table", "표로 보기"))}</summary><table class="table"><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></details>')


def _session(k: int, agent: str, folder: str, missing: int, steps: list[Step]) -> str:
    """A session on the page of this computer: one line, and its story behind a click."""
    stopped, asked = timeline.count(steps, "deny"), timeline.count(steps, "ask")
    did = "".join(f'<span class="{style} word">{e(said)}</span>' for style, n, said in (("bad", stopped, say(f"{stopped:,} stopped", f"{stopped:,}개 막음")), ("ask", asked, say(f"{asked:,} asked about", f"{asked:,}개 물어봄")),
                                                                                       ("bad", missing, say(f"{missing:,} missing", f"{missing:,}개 없어짐"))) if n)
    return (f'<details class="small session"><summary><span><code>{e(folder)}</code><span>{did}</span><span>{e(agent)}, {_word(_steps_of(len(steps)))}</span><span class="at">{_word(_span(steps[0].at, steps[-1].at))}</span></span></summary>'
            + (f'<p class="gone">{e(cut(missing))}</p>' if missing else "") + _story(steps, f"t{k}s", brief=True) + "</details>")


def computer(rows: list, verdict: str, label: str, sentence: str, records: list[tuple[str, str, int, list[dict]]], began: list[float]) -> str:
    """How this computer is protected. rows: of start.rows(); records: (agent, folder, missing steps, events) of each session, the latest first; began: when each day did."""
    todo = "".join(f"<li>{e(_sentence(row.do or row.how))}{f'<pre>{e(row.command)}</pre>' if row.command else ''}</li>" for row in rows if row.style)
    body = [f"<h2>{e(say('What to do now', '이제 할 일'))}</h2><ul>{todo}</ul>"] if todo else []
    if records:
        body.append(f"<h2>{e(say(f'The last {len(began)} days', f'지난 {len(began)}일'))}</h2>{_week(_days([event for *_, events in records for event in events], began))}")
    told = [(agent, folder, missing, timeline.told(events)) for agent, folder, missing, events in records]
    tell = [row for row in told if row[2] or any(step.action in ("ask", "deny") for step in row[3])]
    if tell:
        more = len(tell) - SESSIONS
        rest = f'<p class="quiet">{e(say(f"{more:,} more: pah session list", f"{more:,}개 더 있습니다: pah session list"))}</p>' if more > 0 else ""
        body.append(f"<h2>{e(say('Where the guard stepped in', '가드가 나선 세션'))}</h2>{''.join(_session(k, *row) for k, row in enumerate(tell[:SESSIONS]))}{rest}")
    state = "".join(f"<tr><td>{e(row.what)}</td><td>{e(_sentence(row.how))}{f'<code>{e(row.command)}</code>' if row.command else ''}</td></tr>" for row in rows if not row.style and row.what != week(len(began)))
    if state:
        body.append(f"<h2>{e(say('Also', '그 밖에') if body else say('This computer', '이 컴퓨터'))}</h2><table class=\"state\"><tbody>{state}</tbody></table>")
    return document(lang.now(), say(f"{label}: the guard of this computer", f"{label}: 이 컴퓨터의 가드"), verdict, label, sentence, "", "".join(body), _kept(), STYLE)
