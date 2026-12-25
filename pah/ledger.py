"""The protection log: every change to what the guard allows, in order, each entry chained to the one before.

Shirudo (OpenAI and Cisco, 2026) keeps a hardware-backed record of every protection loaded or removed, so nobody can
quietly switch one off and pretend it was never there. pah has no TPM to lean on, so it does the part a file can do:
`protection-log.jsonl` in the guard's folder holds one entry per change (a shield added, enforced or removed, a project
trusted, a configuration baseline accepted, hooks installed, a file restored from quarantine), each carrying the
SHA-256 of the entry before it, and `protection-log.head` holds the newest hash.

`pah log verify` recomputes the chain. An edited entry, a deleted or reordered one, a cut-off tail and a deleted log
all show. What a chain alone cannot show is someone with your file permissions rewriting the whole history and its
head consistently; for that, note the head somewhere else (`pah log` prints it) and check against it later with
`pah log verify --anchor HASH`: an anchor noted earlier must still be in the chain. Nor does it show who wrote an entry:
the same someone can add one in pah's own form, and it verifies. So the check lists every entry after the anchor, for the
person to say which are theirs.

The agent cannot write here: the guard denies edits to its own folder and asks before commands that touch it.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from .lazyre import lazy

GENESIS = "0" * 64
_CONTROL = lazy(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff]")
_DETAIL_LIMIT = 500


def _home() -> Path:
    from . import guard  # read at call time: tests and PAH_HOME move it

    return guard.HOME


def path() -> Path:
    return _home() / "protection-log.jsonl"


def head_path() -> Path:
    return _home() / "protection-log.head"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean(value, limit: int = _DETAIL_LIMIT):
    """What goes into the log: no control or invisible characters, no unbounded strings."""
    if isinstance(value, str):
        text = _CONTROL.sub("", value)
        return text if len(text) <= limit else text[: limit - 1] + "…"
    if isinstance(value, dict):
        return {str(k)[:64]: clean(v, limit) for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        return [clean(v, limit) for v in list(value)[:50]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return clean(str(value), limit)


def _digest(entry: dict) -> str:
    body = {k: entry[k] for k in ("n", "t", "action", "detail", "prev") if k in entry}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


def _gone(lock: Path) -> bool:
    """The process that holds the lock was ended before it could let go. Windows does not say so without harm to the process (os.kill
    ends it there), so there the lock's age decides alone."""
    if os.name == "nt":
        return False
    try:
        holder = int(lock.read_text(encoding="ascii") or 0)
        if holder > 0:
            os.kill(holder, 0)
    except ProcessLookupError:
        return True
    except (OSError, ValueError):
        pass
    return False


class _Lock:
    """One writer at a time: two agents' hooks or two terminals must not fork the chain."""

    def __init__(self, target: Path, wait: float = 5.0, stale: float = 30.0):
        self.file = target.with_suffix(".lock")
        self.wait, self.stale = wait, stale

    def __enter__(self):
        deadline = time.monotonic() + self.wait
        while True:
            try:
                fd = os.open(self.file, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    os.write(fd, str(os.getpid()).encode())
                finally:
                    os.close(fd)
                return self
            except FileExistsError:
                try:
                    if time.time() - self.file.stat().st_mtime > self.stale or _gone(self.file):
                        self.file.unlink()
                        continue
                except OSError:
                    pass
                if time.monotonic() > deadline:
                    raise RuntimeError(f"the protection log is locked ({self.file}); try again")
                time.sleep(0.05)

    def __exit__(self, *exc):
        try:
            self.file.unlink()
        except OSError:
            pass


def _read_lines() -> list[str]:
    try:
        # At line feeds only: splitlines() also cuts at U+2028 and U+0085, which a file's name may hold.
        return [line for line in path().read_text(encoding="utf-8").split("\n") if line.strip()]
    except FileNotFoundError:
        return []


def _last() -> dict | None:
    lines = _read_lines()
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except ValueError:
        return None


def record(action: str, /, **detail) -> dict:
    """Append one change to the log and move the head. Returns the entry written."""
    home = _home()
    home.mkdir(parents=True, exist_ok=True)
    with _Lock(path()):
        last = _last()
        if last is None and _read_lines():
            raise RuntimeError(f"the protection log's last line is unreadable; run `pah log verify` ({path()})")
        entry = {"n": (last or {}).get("n", 0) + 1, "t": now(), "action": clean(action, 64), "detail": clean(detail),
                 "prev": (last or {}).get("hash", GENESIS)}
        entry["hash"] = _digest(entry)
        with path().open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry) + "\n")
        tmp = head_path().with_suffix(".tmp")
        tmp.write_text(f"{entry['n']} {entry['hash']}\n", encoding="utf-8")
        os.replace(tmp, head_path())
    return entry


def file_hash(name: str) -> str:
    """The hash of one of the guard's own files, or "" when it is not there."""
    try:
        return hashlib.sha256((_home() / name).read_bytes()).hexdigest()
    except OSError:
        return ""


def drift() -> list[str]:
    """trusted.json and baseline.json against what they held after their last change in the log. (Shields and keys: shields.drift.)"""
    items, problems = entries(), []
    if not items:
        return problems
    for name, prefix, again in (("trusted.json", "trust-", "pah trust"), ("baseline.json", "watch-", "pah watch accept")):
        want, logged, projects = None, False, set()
        for e in items:
            detail, action = e.get("detail") or {}, str(e.get("action", ""))
            if action == "log-start":
                want, logged = detail.get(name, ""), True
            elif action.startswith(prefix):
                want, logged = detail.get("sha"), True  # None: written by a version that did not note the hash yet
                (projects.add if action == "trust-add" else projects.discard)(detail.get("path"))
        held = file_hash(name)
        if not logged:
            if held and _has_state(_home() / name, ""):
                problems.append(f"{name} has content, but the protection log has no entry for it: it was written by something else, or before "
                                f"version 0.6.0 (after checking it, `{again}` records it)")
        elif want is not None:
            if held != want:
                problems.append(f"{name} was {'changed' if held and want else 'written' if held else 'deleted'} outside pah (it no longer matches the log)")
        elif name == "trusted.json":
            try:
                stored = {str(p) for p in json.loads((_home() / name).read_text(encoding="utf-8"))}
            except (OSError, ValueError, TypeError):
                stored = set()
            problems += [f"{p[:200]} is trusted in {name}, but the protection log never trusted it" for p in sorted(stored - projects)]
            problems += [f"{str(p)[:200]} was removed from {name} without an entry in the protection log" for p in sorted(map(str, projects - stored))]
    return problems


def start() -> dict:
    """Begin the log where the guard's state is older than it: what is there now, by its hash, and the head an earlier log left."""
    home, found = _home(), {}
    for name in _LOGGED:
        try:
            found[name] = hashlib.sha256((home / name).read_bytes()).hexdigest()
        except OSError:
            pass
    head = _head()
    if head is not None:
        found["earlier log"] = f"{head[0]} entries, head {head[1]}, gone"
    return record("log-start", **found)


def entries() -> list[dict]:
    """The entries that parse, in file order (verify says whether they hold together). Their detail is a dict for every reader,
    also where another hand wrote something else there: that is kept under "?"."""
    out = []
    for line in _read_lines():
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(entry, dict):
            out.append(_readable(entry))
    return out


def _readable(entry: dict) -> dict:
    detail = entry.get("detail")
    return entry if isinstance(detail, dict) else {**entry, "detail": {} if detail is None else {"?": detail}}


def _head() -> tuple[int, str] | None:
    try:
        n, h = head_path().read_text(encoding="utf-8").split()
        return int(n), h
    except (OSError, ValueError):
        return None


# Files whose every change is logged. When one of them has content and there is no log at all, the log was removed.
_LOGGED = {"shields.json": "shields", "shield-keys.json": "keys", "trusted.json": "", "baseline.json": ""}


def _has_state(file: Path, field: str) -> bool:
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True
    return bool(data.get(field) if field and isinstance(data, dict) else data)


def verify(anchor: str | None = None) -> dict:
    """Recompute the chain. ok is False when an entry was edited, removed, reordered or cut off, or when an anchor
    noted earlier is no longer in it. With an anchor, "after" holds every entry that follows it: the chain vouches for their
    order, not for who wrote them. It is None when there is no anchor or the log does not hold it."""
    problems: list[str] = []
    prev, expected_n, hashes, kept = GENESIS, 1, [], []
    lines = _read_lines()
    for i, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict):
                raise ValueError
        except (ValueError, RecursionError):
            problems.append(f"line {i} is not a log entry")
            continue
        n = entry.get("n")
        if n != expected_n:
            problems.append(f"entry {expected_n} is missing or out of order (found entry {n} on line {i})")
        if entry.get("prev") != prev:
            problems.append(f"entry {n} does not follow the entry before it: something before it was changed or removed")
        if set(entry) - {"n", "t", "action", "detail", "prev", "hash"} or not isinstance(entry.get("detail"), dict):
            problems.append(f"entry {n} has something in it that pah never writes")
        if entry.get("hash") != _digest(entry):
            problems.append(f"entry {n} was edited after it was written")
        prev = entry.get("hash", "")
        hashes.append(prev)
        kept.append(_readable(entry))
        expected_n = (n if isinstance(n, int) else expected_n) + 1
    head, home = _head(), _home()
    if head is None:
        if not lines:
            left = [name for name, what in _LOGGED.items() if _has_state(home / name, what)]
            if left:
                problems.append(f"there is no log, but {' and '.join(left)} in {home} hold changes that are always logged: the log was "
                                "deleted, or they were made before version 0.6.0 (`pah log start` records that you checked them)")
        else:
            problems.append(f"the head file is missing ({head_path()}), so a cut-off tail would not show")
    else:
        n, h = head
        if not lines:
            problems.append(f"the log is empty or deleted, but its head says it had {n} entries")
        elif h != prev:
            problems.append(f"the newest entry is not the head ({n} {h[:16]}…): entries after it were removed, or the "
                            "head was changed")
    after = None
    if anchor is not None:  # an empty one too: a script whose variable was empty must not read "OK"
        anchor = anchor.strip().lower()
        at = next((i for i, h in enumerate(hashes) if str(h).startswith(anchor)), None)
        if len(anchor) < 12:
            problems.append(f"the anchor \"{anchor}\" is too short to check anything: give the head as `pah log` printed it, at least its first 12 characters")
        elif at is None:
            problems.append(f"the anchor {anchor[:16]} is not in the chain: the history before it was rewritten")
        else:
            after = kept[at + 1:]
    return {"ok": not problems, "count": len(lines), "head": prev if lines else "", "problems": problems, "after": after,
            "path": str(path())}
