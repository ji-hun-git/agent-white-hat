"""What an agent did earlier in a session, so the guard can judge a step by the steps before it.

Every hook call appends one line to ~/.personal-anti-hack/sessions/<id>.jsonl: the kind of step, its tags (a credential
read, a download, data sent out, instructions found in a tool's output, ...), what the guard answered and, for a step that was
stopped or asked about, why. No file contents, command output or secret values are kept: only a short description with
anything token-shaped masked. Files older than a week are removed. Nothing leaves the machine.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Iterator
from pathlib import Path

from .appending import append as append_line
from .guard import HOME
from .hashes import sha256
from .lazyre import lazy

SESSIONS = HOME / "sessions"
WINDOW = 12 * 3600  # steps older than this no longer count toward a chain
KEEP_DAYS = 7
MAX_SESSIONS = 200
MAX_LINES = 400

_ID_KEYS = ("session_id", "sessionId", "conversation_id", "conversationId", "thread_id", "threadId", "task_id", "taskId",
            "chat_id", "chatId")


def session_key(agent: str, data: dict) -> str:
    """The agent's own session id when its hook payload has one. Otherwise all of that agent's steps within WINDOW count as
    one session: keyed by folder, a chain that changes folders between steps would never be seen."""
    for key in _ID_KEYS:
        value = data.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            return f"{agent}:{str(value).strip()[:200]}"
    return f"{agent}:no-session-id"


# Steps that open a chain are kept a second time, in a file of their own: four hundred harmless steps must not push the credential
# that was read before them out of the memory.
OPENERS = ("cred", "hunt", "stage", "injected", "fetch", "clone", "move", "cred_weak", "kept", "shown", "wrote")
MAX_OPENERS = 1500


def _openers(path: Path) -> Path:
    return path.with_suffix(".first")


def _keep_opener(path: Path, event: dict) -> None:
    tags = {k: v for k, v in (event.get("tags") or {}).items() if k in OPENERS}
    if not tags:
        return
    kept = _openers(path)
    said = json.dumps(tags, separators=(",", ":"), sort_keys=True)
    old = _lines(kept, 2_000_000)
    if any(said in line for line in old):
        return  # the same thing again opens nothing new
    line = json.dumps({k: v for k, v in event.items() if k != "why"} | {"tags": tags}, separators=(",", ":"), sort_keys=True)
    if len(old) >= MAX_OPENERS:  # the first ones and the latest ones
        kept.write_text("\n".join([*old[:500], *old[-(MAX_OPENERS - 700):], line]) + "\n", encoding="utf-8")
        return
    append_line(kept, (line + "\n").encode("utf-8", "replace"))


# How many steps were recorded, one byte for each, kept outside the guard's folder: a session whose record is shorter than that was
# cut or deleted, and a guard that has forgotten what was read would let it be sent.
def _counters() -> Path:
    if os.environ.get("PAH_HOME"):
        return SESSIONS.parent / "counted"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "agent-white-hat" / "sessions"


def _count(path: Path, now: int | None = None) -> None:
    """One more step on record, or `now` of them after the record was shortened."""
    try:
        folder = _counters()
        folder.mkdir(parents=True, exist_ok=True)
        if now is None:
            append_line(folder / path.stem, b".")
        else:
            (folder / path.stem).write_bytes(b"." * now)
    except OSError:
        pass


def _delete(path: Path) -> None:
    """A session that pah itself forgets: the count goes first, since a count without a record says that something else deleted it."""
    try:
        (_counters() / path.stem).unlink(missing_ok=True)
    except OSError:
        pass
    path.unlink()
    _openers(path).unlink(missing_ok=True)


LOST = "lost|something that is no longer on record (the record of this session was cut or deleted)"


def _counted(path: Path) -> int:
    """How many steps of this session were recorded. A hook writes its step and then counts it, so whoever compares the two reads the count
    first: a step that is taken meanwhile is then one more on record, and never one that is missing."""
    try:
        return (_counters() / path.stem).stat().st_size
    except OSError:
        return 0


def deleted() -> int:
    """How many sessions have no record left although pah did not delete it: clear() and prune() take the count away as well."""
    def left(name: str) -> int:
        try:
            return (SESSIONS / f"{name}.jsonl").stat().st_size
        except OSError:
            return 0

    try:
        return sum(not left(counter.name) for counter in _counters().iterdir())
    except OSError:
        return 0


def _lines(path: Path, size: int) -> list[str]:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - size))
            return fh.read().decode("utf-8", "replace").rstrip("\n").split("\n")  # not splitlines(), which also cuts at U+2028 inside a name
    except OSError:
        return []


def _file(key: str) -> Path:
    return SESSIONS / (sha256(key.encode("utf-8", "replace")).hexdigest()[:24] + ".jsonl")


_SECRETISH = lazy(
    r"(?i)((?:authorization|x-api-key|api[_-]?key|access[_-]?token|token|secret|password|passwd|pwd)[\"']?\s*[:=]\s*"
    r"(?:bearer\s+|token\s+|basic\s+)?|bearer\s+|--password[= ]|\s-p(?=\S{6,}))[\"']?[^\s\"'&;|]+"
    r"|sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_\w{8,}|(?:AKIA|ASIA)[0-9A-Z]{8,}|xox[abprs]-[\w-]{8,}"
    r"|npm_[A-Za-z0-9]{8,}|hf_[A-Za-z0-9]{8,}|AIza[\w-]{8,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*|[A-Za-z0-9+/=_-]{40,}")


def _hidden(m: re.Match, known: set[str]) -> str:
    """What stands in the place of something that looks like a secret. A long path of a Mac or of Linux looks like one as well, being letters and
    slashes: there only the pieces that could be a key are hidden. known: pieces that are none."""
    said = m.group()
    if said in known:  # a folder with a long name, between backslashes
        return said
    word = re.split(r"[\s\"'=(]", m.string[max(0, m.start() - 300):m.start()])[-1] + said
    if m.group(1) is not None or not re.match(r"(?:~|\.\.?|[A-Za-z]:)?(?:/[^/]+){3}", word) and not re.fullmatch(r"[a-z_-]+(?:/[a-z_-]+)+", said):
        return (m.group(1) or "") + "…"
    return "/".join(piece if piece in known else "…" if len(piece) >= 40 or re.search(r"[+=]", piece) or len(piece) >= 20 and re.search(r"\d", piece) or len(piece) >= 10 and all(re.search(kind, piece) for kind in ("[a-z]", "[A-Z]", "[0-9]"))
                    else piece for piece in said.split("/"))


def mask(text: str, limit: int = 180, cwd: str = "") -> str:
    """A description safe to keep: values that look like secrets become '…', and the text is cut short. The home folder and cwd, where the step
    runs, keep their names: a Mac's temporary folder (/var/folders/td/<30 letters and digits>/T) looks like a key."""
    text = " ".join(str(text).split())
    if _SECRETISH.search(text):
        known = {piece for folder in (os.path.expanduser("~"), cwd) for piece in re.split(r"[\\/]", folder)}
        text = _SECRETISH.sub(lambda m: _hidden(m, known), text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def load(key: str, now: float | None = None, window: float = WINDOW) -> list[dict]:
    """Steps recorded for this session within the window, oldest first."""
    path = _file(key)
    counted = _counted(path)
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 400_000))
            raw = fh.read().decode("utf-8", "replace")
    except OSError:
        size, raw = 0, ""
    now = time.time() if now is None else now
    if counted > (raw.count("\n") if size <= 400_000 else len(_lines(path, 1 << 30))):
        lost = [{"t": now, "agent": "", "tool": "", "kind": "output", "text": "the record of this session was cut or deleted", "tags": {"cred_weak": [LOST]}, "action": "defer", "alerts": [], "cwd": ""}]
    else:
        lost = []
    if not raw:
        return lost
    events = []
    for line in raw.rstrip("\n").split("\n")[-MAX_LINES:]:
        try:
            event = json.loads(line)
        except ValueError:
            continue  # the first line after seeking into the middle of the file, or a torn write
        if isinstance(event, dict) and now - float(event.get("t", 0)) <= window:
            events.append(event)
    if size > 400_000 or raw.count("\n") > MAX_LINES:
        start = events[0].get("t", 0) if events else now
        early = []
        for line in _lines(_openers(path), 2_000_000):
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and now - float(event.get("t", 0)) <= window and float(event.get("t", 0)) < float(start):
                early.append(event)
        events = early + events
    return lost + events


def append(key: str, event: dict) -> None:
    """Record one step. Hooks of the same session may do so at the same moment."""
    try:
        SESSIONS.mkdir(parents=True, exist_ok=True)
        path = _file(key)
        line = json.dumps(event, separators=(",", ":")) + "\n"
        append_line(path, line.encode("utf-8", "replace"))
        _count(path)
        _keep_opener(path, event)
        if path.stat().st_size > 1_500_000:
            kept = path.read_text(encoding="utf-8", errors="replace").rstrip("\n").split("\n")[-MAX_LINES:]
            tmp = path.with_suffix(".tmp")
            tmp.write_text("\n".join(kept) + "\n", encoding="utf-8")
            os.replace(tmp, path)
            _count(path, len(kept) - 40)  # steps that were being written meanwhile are not missed
        if int(time.time()) % 50 == 0:
            prune()
    except OSError:
        pass  # a guard that cannot write its log still judges the step


def prune(now: float | None = None) -> int:
    now = time.time() if now is None else now
    removed = 0
    try:
        files = sorted(SESSIONS.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return 0
    for i, path in enumerate(files):
        try:
            if i >= MAX_SESSIONS or now - path.stat().st_mtime > KEEP_DAYS * 86400:
                _delete(path)
                removed += 1
        except OSError:
            pass
    try:
        for counter in _counters().iterdir():
            if now - counter.stat().st_mtime > KEEP_DAYS * 86400:
                counter.unlink()
    except OSError:
        pass
    return removed


def _events(raw: str) -> list[dict]:
    """The steps in a record. A line that something else damaged is left out."""
    events = []
    for line in raw.rstrip("\n").split("\n"):
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and isinstance(event.get("t"), (int, float)) and 0 <= event["t"] < 1e11:
            events.append(event)
    return events


def _recent(limit: int) -> Iterator[tuple[dict, list[dict]]]:
    """What a list says about a session, and its steps, the latest session first."""
    try:
        files = sorted(SESSIONS.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    except OSError:
        return
    for path in files:
        counted = _counted(path)
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:  # deleted since the folder was listed
            continue
        if events := _events(raw):
            did = [e.get("action") for e in events]
            yield {"id": path.stem, "agent": events[-1].get("agent", ""), "cwd": events[-1].get("cwd", ""), "steps": len(events), "alerts": [a for e in events for a in e.get("alerts", [])],
                   "denied": did.count("deny"), "asked": did.count("ask"), "missing": max(0, counted - raw.count("\n")), "last": events[-1]["t"], "path": str(path)}, events


def sessions(limit: int = 20) -> list[dict]:
    """Recent sessions, newest first: id, agent, folder, number of steps, how many were refused or asked about, how many are missing from
    the record, alerts and when it was last active."""
    return [row for row, _ in _recent(limit)]


def lately(now: float | None = None) -> list[tuple[dict, list[dict]]]:
    """The sessions of today and the six days before, the latest first: each as sessions() has it, and its steps of these days."""
    first = days(now)[0]
    return [(row, some) for row, events in _recent(MAX_SESSIONS) if (some := [e for e in events if e["t"] >= first])]


def days(now: float | None = None) -> list[float]:
    """When each of the days that the guard remembers began on the clock of this computer, today at the end."""
    today = time.localtime(time.time() if now is None else now)
    return [time.mktime((today.tm_year, today.tm_mon, today.tm_mday - n, 0, 0, 0, 0, 0, -1)) for n in reversed(range(KEEP_DAYS))]


def _named(session_id: str) -> Path | None:
    """The record of a session, by its id, by the beginning of it that `pah session list` shows, or as 'latest'."""
    if session_id == "latest":
        recent = sessions(1)
        return Path(recent[0]["path"]) if recent else None
    said = session_id.strip().lower()
    found = list(SESSIONS.glob(f"{said}*.jsonl")) if re.fullmatch(r"[0-9a-f]{4,24}", said) else []
    return found[0] if len(found) == 1 else None


def events_of(session_id: str) -> list[dict]:
    """All recorded steps of one session."""
    path = _named(session_id)
    try:
        return _events(path.read_text(encoding="utf-8", errors="replace")) if path else []
    except OSError:
        return []


def missing(session_id: str) -> int:
    """How many steps are missing from the record of one session."""
    path = _named(session_id)
    return max(0, _counted(path) - path.read_bytes().count(b"\n")) if path else 0


def clear(session_id: str | None = None) -> int:
    """Forget one session's steps, or all of them."""
    if session_id:
        path = _named(session_id)
        if path is None:
            return 0
        try:
            _delete(path)
            return 1
        except OSError:
            return 0
    count = 0
    for path in SESSIONS.glob("*.jsonl"):
        try:
            _delete(path)
            count += 1
        except OSError:
            pass
    try:
        for counter in _counters().iterdir():  # of sessions whose record something else deleted: the person has seen it and starts anew
            counter.unlink()
    except OSError:
        pass
    return count
