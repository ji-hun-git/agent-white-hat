"""What an agent did, told as a story: the steps that were stopped, asked about or that such a step goes back to stand out with their reasons,
and what was ordinary is folded away between them. session.py keeps the record; lines() draws the story for a terminal, pages.py for a browser.
"""
from __future__ import annotations

import time
from collections import Counter
from collections.abc import Iterator

from . import lang
from .asking import line as worded
from .behavior import _step, _time
from .lang import of_message, say
from .model import clip
from .plaindata import dataclass, field
from .screen import Look, homes_in

TOGETHER = 6  # ordinary steps in a row that still stand one below the other
LATEST = 8  # and at the end of the record: "what did it just do?" is the usual question
REASONS = 2  # of one step that a terminal shows


@dataclass
class Reason:
    rule: str  # its number, or nothing where the step itself is the reason
    said: str
    after: int | None = None  # the number of the earlier step that it goes back to


@dataclass
class Step:
    n: int
    at: float
    tool: str
    what: str  # the command, the file, the address
    found: list[str] = field(default_factory=list)  # in the answer of a tool: what speaks to the agent
    action: str = "defer"
    why: list[Reason] = field(default_factory=list)
    tags: dict = field(default_factory=dict)
    looked_back_at: bool = False

    @property
    def tells(self) -> bool:
        """Whether the step belongs to the story."""
        return self.action in ("ask", "deny") or bool(self.found) or self.looked_back_at


def told(events: list[dict], first: int = 0) -> list[Step]:
    """The steps of a session's record, in the reader's language; those after the `first` ones, which a live view has shown already."""
    out: list[Step] = []
    for n, e in enumerate(events[first:], first + 1):
        what, found = _said(e)
        step = Step(n, float(e.get("t") or 0), str(e.get("tool", "")), homes_in(what), [homes_in(x) for x in found], str(e.get("action", "defer")), tags=e.get("tags") or {})
        for thing in e.get("why") or [{"rule": rid} for rid in e.get("alerts", [])]:
            after = _goes_back(str(thing.get("what", "")), events[:n - 1])
            step.why.append(Reason(str(thing.get("rule", "")), homes_in(worded(thing)), after))
            if after and after > first:
                out[after - 1 - first].looked_back_at = True
        step.why.sort(key=lambda reason: bool(reason.rule) + (bool(reason.rule) and not reason.after))  # the step itself, then what it goes back to
        out.append(step)
    return out


def _said(e: dict) -> tuple[str, list[str]]:
    """What a step was: the command itself, and of a tool's answer what was found in it."""
    text = str(e.get("text", ""))
    if e.get("kind") != "output":
        return text, []
    if names := (e.get("tags") or {}).get("shown"):
        said = ", ".join(f"{name} ({kind})" for kind, _, name in (str(n).partition("|") for n in names))
        return say(f"its answer says to install or run {said}", f"돌려준 답이 설치하거나 실행하라고 한 것: {said}"), []
    if found := text.partition(" output: ")[2]:
        some = found.split("; ")
        some = some[:-1] if len(some) > 1 and some[-1].endswith("…") else some  # the last one was cut on its way into the record
        return say("its answer holds text aimed at the agent:", "돌려준 답에 에이전트를 노린 글이 있음:"), [of_message(x, lang.now()) for x in some]
    return of_message(text, lang.now()), []


def _goes_back(said: str, earlier: list[dict]) -> int | None:
    """The earlier step that a reason speaks of. It quotes the time of that step together with its words, with the place it read, or with the text that
    named a package."""
    for n, e in enumerate(earlier, 1):
        at, tags = _time(e), e.get("tags") or {}
        if at not in said:
            continue
        if _step(e) in said:
            return n
        named = [str(v).split("|", 1)[-1] for some in tags.values() for v in some] if e.get("kind") == "read" else [str(e.get("text", ""))[:120]] if tags.get("shown") else []
        if f"({at})" in said and any(len(x) > 3 and x in said for x in named):
            return n
    return None


def folded(steps: list[Step], together: int = TOGETHER, latest: int = LATEST) -> Iterator[Step | list[Step]]:
    """The steps in their order, with a list in the place of every long row of ordinary ones."""
    row: list[Step] = []
    for step in steps:
        if not step.tells:
            row.append(step)
            continue
        yield from [row] if len(row) > together else row
        row = []
        yield step
    end = max(0, len(row) - latest)
    yield from [row[:end], *row[end:]] if end > 1 or end and not latest else row


def tools_of(row: list[Step]) -> str:
    """Which tools a row of ordinary steps used, the most used first."""
    used = Counter(step.tool or "?" for step in row).most_common()
    shown = [f"{n:,} {tool}" if lang.now() == "en" else f"{tool} {n:,}" for tool, n in used[:4]]
    if rest := sum(n for _, n in used[4:]):
        shown.append(say(f"{rest:,} other", f"그 밖에 {rest:,}"))
    return ", ".join(shown)


def ordinary(row: list[Step]) -> str:
    return say(f"{len(row):,} ordinary step{'' if len(row) == 1 else 's'}", f"평범한 단계 {len(row):,}개")


def count(steps: list[Step], action: str) -> int:
    return sum(step.action == action for step in steps)


def headline(steps: list[Step]) -> list[str]:
    """What the guard did in a session, in one or two sentences."""
    stopped, asked = count(steps, "deny"), count(steps, "ask")
    if not stopped and not asked:
        return [say("Nothing in this session had to be stopped.", "이 세션에서는 막을 일이 없었습니다.")]
    out = []
    if stopped:
        out.append(say(f"The guard stopped {stopped:,} step{'' if stopped == 1 else 's'} before {'it' if stopped == 1 else 'they'} ran.", f"가드가 단계 {stopped:,}개를 실행되기 전에 막았습니다."))
    if asked:
        out.append(say(f"It asked you about {asked:,}: {'that one' if asked == 1 else 'those'} ran only if you said yes." if stopped else
                       f"The guard asked you about {asked:,} step{'' if asked == 1 else 's'}: {'it' if asked == 1 else 'they'} ran only if you said yes.",
                       f"{asked:,}개는 먼저 물어보았고, 허용했을 때만 실행되었습니다." if stopped else f"가드가 단계 {asked:,}개를 먼저 물어보았고, 허용했을 때만 실행되었습니다."))
    return out


def more_reasons(n: int) -> str:
    return say(f"{n:,} more reason{'' if n == 1 else 's'}", f"이유 {n:,}개 더")


def back(reason: Reason) -> str:
    return say(f"see step {reason.after}", f"{reason.after}단계 참고") if reason.after else ""


MARKS = {"deny": ("block", " STOPPED ", " 막음 "), "ask": ("warn", " ASKED ", " 물어봄 ")}


def lines(steps: list[Step], look: Look, everything: bool = False, tags: bool = False) -> list[str]:
    """The story on a terminal. A pipe gets every step, since a program that searches it cannot ask for more."""
    out: list[str] = []
    under = " " * 16
    for item in steps if everything or look.width is None else folded(steps):
        if isinstance(item, list):
            out += look.flow([("quiet", f"{ordinary(item)}: {tools_of(item)}")], "   …  ")
            continue
        style, en, ko = MARKS.get(item.action, ("", "", ""))
        out += look.flow([("quiet", time.strftime("%H:%M:%S", time.localtime(item.at))), ("", item.tool[:22]), (style, say(en, ko)), ("", clip(item.what, 160))], f"{item.n:>4}  ", under)
        for one in item.found:
            out += look.flow([("medium", clip(one, 200))], under)
        few = item.why if everything or look.width is None or len(item.why) <= REASONS + 1 else item.why[:REASONS]
        for reason in few:
            out += look.flow([("high" if item.action == "deny" else "medium", reason.rule), ("", reason.said), ("quiet", back(reason))], under)
        if len(few) < len(item.why):
            out += look.flow([("quiet", more_reasons(len(item.why) - len(few)))], under)
        if tags and item.tags:
            out += look.flow([("quiet", "; ".join(f"{k}: {', '.join(v)[:80]}" for k, v in item.tags.items()))], under)
    return out
