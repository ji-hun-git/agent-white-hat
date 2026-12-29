"""`pah live`: what the agents of this computer do, on a second screen while they do it. The hooks write each step down before it runs; this reads
their records again and again and shows what is new, with the guard's answer to it. It changes nothing, and no agent waits for it.
"""
from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from . import session
from .lang import say
from .model import shown
from .outline import counted
from .plaindata import dataclass
from .screen import Look, at_home
from .start import NAMES
from .timeline import lines, told

EVERY = 0.4  # seconds between two looks at the records
JUST_NOW = 600  # so many seconds back the last session may lie for its latest steps to stand on the screen at the start
FIRST = 5  # that many of them


@dataclass
class News:
    path: str
    events: list[dict]  # all steps on record
    before: int = 0  # so many of them were there already
    lost: int = 0  # steps that something other than pah took out of the record


def _sizes() -> dict[str, int]:
    """{record: its size}: one look at the folder, however many sessions there are."""
    try:
        with os.scandir(session.SESSIONS) as folder:
            return {e.path: e.stat().st_size for e in folder if e.name.endswith(".jsonl")}
    except OSError:
        return {}


def _read(path: str) -> bytes:
    """A record up to the end of its last whole line: a step that is being written down right now is there at the next look."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return b""
    return raw[:raw.rfind(b"\n") + 1]


def _steps(raw: bytes) -> list[dict]:
    return session._events(raw.decode("utf-8", "replace"))


def _taken_out(path: str) -> int:
    """How many steps are missing from a record. The count is read first (session._counted says why)."""
    there = session._counted(Path(path))
    return max(0, there - _read(path).count(b"\n"))


def arriving(sleep: Callable[[float], None] = time.sleep) -> Iterator[News]:
    """What is new on record, each time something is, until `sleep` ends it."""
    known, until, said, doubted, looked = _sizes(), {}, {}, set(), time.time()
    for path in sorted(known, key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0)[-1:]:
        raw = _read(path)
        if (some := _steps(raw)) and looked - some[-1]["t"] < JUST_NOW:
            known[path] = len(raw)
            yield News(path, some, max(0, len(some) - FIRST))
    while True:
        sleep(EVERY)
        for path in doubted:  # a hook that shortens a long record counts anew right after it: only what is still missing now was taken out
            if (lost := _taken_out(path)) > said.get(path, 0):
                said[path] = lost
                yield News(path, _steps(_read(path)), lost=lost)
        now, new = _sizes(), []
        doubted = {path for path in known if path not in now}
        for path, size in now.items():
            if size == (old := known.get(path, 0)):
                continue
            there = session._counted(Path(path))
            raw = _read(path)
            events = _steps(raw)
            if there - raw.count(b"\n") > said.get(path, 0):
                doubted.add(path)
            if path in doubted:
                before = sum(e["t"] <= until.get(path, looked) for e in events)
            elif len(raw) >= old:
                before = len(_steps(raw[:old]))
            else:  # a hook shortened it, and its own step is the last one
                before = min(sum(e["t"] <= until.get(path, looked) for e in events), len(events) - 1)
            known[path] = len(raw)
            if len(events) > before >= 0:
                until[path] = events[-1]["t"]
                new.append(News(path, events, before))
        yield from sorted(new, key=lambda one: one.events[-1]["t"])
        known, looked = {path: size for path, size in known.items() if path in now}, time.time()


def opening() -> list:
    """What stands above the first step: whose steps will come, and whose will not."""
    from .install import guarded

    state = guarded()
    on = ", ".join(NAMES.get(agent, agent) for agent, how in state.items() if how in ("on", "old"))
    off = ", ".join(NAMES.get(agent, agent) for agent, how in state.items() if how not in ("on", "old"))
    if not on:
        return [(say("No agent on this computer runs the guard yet, so nothing will appear here. To see what would be set up:",
                     "이 컴퓨터에는 아직 가드가 켜진 에이전트가 없어서, 여기에 나올 것이 없습니다. 무엇이 설치되는지 보려면:"), "pah install")]
    out: list = [say(f"Each step of {on} appears here before it runs. Ctrl+C ends this.", f"{on}의 단계가 실행되기 전에 여기에 나옵니다. Ctrl+C로 끝냅니다.")]
    if off:
        out.append((say(f"The guard is not in {off}. To add it:", f"{off}에는 가드가 없습니다. 추가하려면:"), "pah install"))
    return out


def follow(look: Look, stops: bool = False, as_json: bool = False, bell: bool = False, sleep: Callable[[float], None] = time.sleep) -> tuple[int, int, int]:
    """Shows each step as it comes, until Ctrl+C: (steps, stopped, asked about)."""
    seen = stopped = asked = 0
    last = None
    try:
        for news in arriving(sleep):
            name, new = Path(news.path).stem, [] if news.lost else news.events[news.before:]
            seen, stopped, asked = seen + len(new), stopped + sum(e.get("action") == "deny" for e in new), asked + sum(e.get("action") == "ask" for e in new)
            if as_json:
                for one in [{"session": name, "missing": news.lost}] if news.lost else [{"session": name, "n": n, **event} for n, event in enumerate(new, news.before + 1)]:
                    print(json.dumps(one), flush=True)  # in plain ASCII: every line that a program reads is a whole step
                continue
            steps = [s for s in told(news.events, news.before) if not stops or s.action in ("ask", "deny") or s.found] if not news.lost else []
            if not steps and not news.lost:
                continue
            if news.path != last:
                by = news.events[-1] if news.events else {}
                agent = str(by.get("agent", ""))
                head = look.flow([("strong", NAMES.get(agent, shown(agent))), ("", shown(at_home(str(by.get("cwd", ""))))), ("quiet", name[:12])])
                print("\n".join(["", *head] if last else head))
                last = news.path
            if news.lost:
                from .pages import cut

                text = look.flow([("high", cut(news.lost))])
            else:
                text = lines(steps, look, True)
            ring = bell and (news.lost or any(s.action in ("ask", "deny") for s in steps))
            print("\n".join(text) + ("\a" if ring else ""), flush=True)
    except KeyboardInterrupt:
        pass
    return seen, stopped, asked


def ended(seen: int, stopped: int, asked: int) -> str:
    if not seen:
        return say("No step came.", "지나간 단계가 없습니다.")
    if not stopped and not asked:
        return say(f"{counted(seen, 'step')} seen, and nothing had to be stopped.", f"단계 {seen:,}개를 보았고, 막을 일은 없었습니다.")
    some = [text for n, text in ((stopped, say(f"{stopped:,} stopped", f"막은 것 {stopped:,}개")), (asked, say(f"{asked:,} asked about", f"물어본 것 {asked:,}개"))) if n]
    return say(f"{counted(seen, 'step')} seen: {', '.join(some)}.", f"단계 {seen:,}개를 보았습니다. {', '.join(some)}입니다.")
