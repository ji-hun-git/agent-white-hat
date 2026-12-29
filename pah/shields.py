"""Shields: narrow guard rules that bridge the days between an attack becoming known and the fix reaching you.

The idea comes from Shirudo (OpenAI and Cisco, 2026), which shields a running Linux service from one exploit path
until a patch ships: the protection is temporary, scoped to the one path, watched before it is enforced, approved by
the operator, signed, and its loading and removal are recorded. pah's guard sits in front of an AI agent's actions
rather than in the kernel, so here a shield is a rule for those actions:

  match      package versions an agent would install (npm:@ctrl/tinycolor@4.1.1, pypi:name@1.2.3), command patterns,
             hosts (and their subdomains) a command or fetch reaches, and paths a write or read touches
  action     deny or ask; a shield can only make the guard stricter, never allow anything
  mode       monitor (report-only: record what it would have stopped, change nothing) or enforce
  expires    always; at most MAX_DAYS ahead. A shield is a bridge to the real fix, not a permanent rule

`pah shield add` starts a shield in monitor mode; `pah shield report` shows what it caught and how much of that the
guard would otherwise have let through; `pah shield enforce` makes it act. Bundles of shields from a publisher are
signed with Ed25519 and refused unless the user trusts the key. Every change goes into the protection log
(pah/ledger.py), and `pah log verify` compares the shields on disk with what the log says they should be.

The guard reads shields.json on each check; nothing here runs a command, and a broken shields file never stops the
rest of the guard from working.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import ledger
from .appending import append
from .hashes import sha256
from .lazyre import lazy

MAX_DAYS = 90
DEFAULT_DAYS = 14
REASON_LIMIT = 400
TITLE_LIMIT = 120
BUNDLE_FORMAT = "pah-shields/1"
MATCH_KINDS = ("package", "command", "host", "path")
ACTIONS = ("deny", "ask")
MODES = ("monitor", "enforce")
SHA_FIELDS = ("id", "title", "reason", "ref", "match", "action", "expires", "source", "created")
BUILTIN_KEYS = Path(__file__).resolve().parent / "data" / "shield-keys.json"
HITS_LIMIT = 1_000_000

ID = lazy(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}")
HOST = lazy(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
EXACT = lazy(r"v?=*\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?")


class ShieldError(ValueError):
    """A shield, bundle or key that cannot be used, with the reason in words."""


# ------------------------------------------------------------------------------------------- time and storage

def _now() -> datetime:
    return datetime.now(timezone.utc)


def fmt_time(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text: str) -> datetime:
    try:
        text = str(text).strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            text += "T00:00:00Z"
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        raise ShieldError(f"not a date and time: {str(text)[:40]!r} (use 2026-12-01T00:00:00Z)") from None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _home() -> Path:
    from . import guard

    return guard.HOME


def path() -> Path:
    return _home() / "shields.json"


def hits_path() -> Path:
    return _home() / "shield-hits.jsonl"


def keys_path() -> Path:
    return _home() / "shield-keys.json"


def _write_json(target: Path, data) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, target)


def load() -> list[dict]:
    try:
        data = json.loads(path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as err:
        raise ShieldError(f"{path()} is unreadable ({err}); `pah log verify` shows what changed it") from None
    items = data.get("shields") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ShieldError(f"{path()} has no list of shields")
    return [s for s in items if isinstance(s, dict)]


def _save(items: list[dict]) -> None:
    _write_json(path(), {"shields": items})


def get(shield_id: str) -> dict | None:
    return next((s for s in load() if s.get("id") == shield_id), None)


def expired(shield: dict, now: datetime | None = None) -> bool:
    try:
        return parse_time(shield.get("expires", "")) <= (now or _now())
    except ShieldError:
        return True


def active() -> list[dict]:
    now = _now()
    return [s for s in load() if s.get("mode") in MODES and s.get("action") in ACTIONS and not expired(s, now)]


def sha(shield: dict) -> str:
    body = {k: shield.get(k) for k in SHA_FIELDS}
    return sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


# ------------------------------------------------------------------------------------------- validation

def _package_spec(spec: str) -> tuple[str, str, str | None]:
    m = re.fullmatch(r"(npm|pypi):(.+)", str(spec).strip())
    if not m:
        raise ShieldError(f"a package is written npm:name@version or pypi:name@version, not {str(spec)[:60]!r}")
    eco, rest = m.groups()
    if eco == "npm":
        name, version = _npm_token(rest)
    else:
        name, version = _py_token(rest.replace("@", "==", 1) if "@" in rest and "==" not in rest else rest)
    if not name:
        raise ShieldError(f"no package name in {spec!r}")
    if version is not None and not EXACT.fullmatch(version):
        raise ShieldError(f"a shield names one exact version or none, not {version!r} ({spec})")
    return eco, name, version


# What everybody types and edits all day. A shield is about one incident: a pattern that catches several of these is a mistake or an attack.
_EVERYDAY = ("ls", "ls -la", "git status", "git commit -m x", "npm test", "npm run build", "python app.py", "cargo build", "cat README.md", "echo hi", "docker ps",
             "node index.js", "go test ./...", "cd src", "pytest -q", "make")
_EVERYDAY_FILES = ("src/index.ts", "README.md", "package.json", "app/main.py", "tests/test_a.py", "Dockerfile", "lib/util.rb", "docs/guide.md", "/home/ann/shop/src/x.go",
                   "C:/Users/ann/shop/Program.cs", "public/logo.svg", "pyproject.toml", "Makefile", "styles/site.css")


def _broad_path(pattern: str) -> bool:
    return re.fullmatch(r"[*?/\\\[\]!.~]*", pattern) is not None or sum(_path_hit(pattern, p) for p in _EVERYDAY_FILES) > 3


# Hosts that nearly every project needs: a shield on the whole host stops work, not an attack
SHARED_HOSTS = frozenset("""github.com api.github.com codeload.github.com githubusercontent.com raw.githubusercontent.com objects.githubusercontent.com
ghcr.io gitlab.com bitbucket.org npmjs.org npmjs.com registry.npmjs.org yarnpkg.com registry.yarnpkg.com pypi.org pythonhosted.org files.pythonhosted.org
crates.io static.crates.io index.crates.io golang.org proxy.golang.org sum.golang.org rubygems.org maven.org repo1.maven.org repo.maven.apache.org nuget.org
api.nuget.org docker.io docker.com registry-1.docker.io quay.io debian.org deb.debian.org ubuntu.com archive.ubuntu.com google.com googleapis.com
amazonaws.com windows.net microsoft.com cloudflare.com anthropic.com api.anthropic.com openai.com api.openai.com localhost""".split())


def _broad_command(rx: re.Pattern) -> bool:
    return rx.search("") is not None or sum(rx.search(c) is not None for c in _EVERYDAY) > 3


def validate(raw: dict, *, source: str, clamp: bool = False) -> dict:
    """A clean shield from user or bundle input, or ShieldError. With clamp, an expiry beyond MAX_DAYS is cut back
    instead of refused (bundles)."""
    if not isinstance(raw, dict):
        raise ShieldError("a shield is an object")
    sid = str(raw.get("id", ""))
    if not ID.fullmatch(sid):
        raise ShieldError(f"shield id {sid[:40]!r}: use 3 to 64 letters, digits, dots, dashes or underscores")
    reason = ledger.clean(str(raw.get("reason") or ""), REASON_LIMIT).strip()
    if not reason:
        raise ShieldError(f"shield {sid}: say why it exists (--reason); the agent and the user see it")
    title = ledger.clean(str(raw.get("title") or ""), TITLE_LIMIT).strip() or sid
    ref = str(raw.get("ref") or "").strip()
    if ref and (not re.fullmatch(r"https://[^\s<>\"']{3,300}", ref)):
        raise ShieldError(f"shield {sid}: the reference must be an https:// link")
    action = raw.get("action", "deny")
    if action not in ACTIONS:
        raise ShieldError(f"shield {sid}: the action is deny or ask (a shield cannot allow anything)")
    mode = raw.get("mode", "monitor")
    if mode not in MODES:
        raise ShieldError(f"shield {sid}: the mode is monitor or enforce")
    match = raw.get("match")
    if not isinstance(match, dict) or not match:
        raise ShieldError(f"shield {sid}: say what it matches (package, command, host or path)")
    clean_match: dict[str, list[str]] = {}
    for kind, values in match.items():
        if kind not in MATCH_KINDS:
            raise ShieldError(f"shield {sid}: unknown match {kind!r}; use {', '.join(MATCH_KINDS)}")
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list) or not values or len(values) > 50:
            raise ShieldError(f"shield {sid}: {kind} takes a list of 1 to 50 entries")
        out = []
        for v in values:
            v = str(v).strip()
            if not v or len(v) > 300:
                raise ShieldError(f"shield {sid}: empty or overlong {kind} entry")
            if kind == "package":
                _package_spec(v)
            elif kind == "command":
                try:
                    rx = re.compile(v, re.I)
                except re.error as err:
                    raise ShieldError(f"shield {sid}: command pattern {v!r} is not a regular expression ({err})") from None
                if _broad_command(rx):
                    raise ShieldError(f"shield {sid}: command pattern {v!r} matches every command, or nearly")
                if stalls(v):
                    raise ShieldError(f"shield {sid}: command pattern {v!r} can take minutes on one long command, and every step would wait for it; "
                                      "avoid a repeat inside a repeat, such as (a+)+")
            elif kind == "host":
                v = v.lower().rstrip(".")
                if not HOST.fullmatch(v):
                    raise ShieldError(f"shield {sid}: {v!r} is not a host name (subdomains are matched without a *)")
                if v in SHARED_HOSTS:
                    raise ShieldError(f"shield {sid}: nearly every project needs {v}; block the package, or the exact address with --command")
            elif kind == "path" and _broad_path(v):
                raise ShieldError(f"shield {sid}: path pattern {v!r} matches every file, or nearly")
            out.append(v)
        clean_match[kind] = out
    now = _now()
    expires = parse_time(raw.get("expires") or "")
    if expires <= now:
        raise ShieldError(f"shield {sid}: it has already expired ({fmt_time(expires)})")
    limit = now + timedelta(days=MAX_DAYS)
    if expires > limit + timedelta(minutes=5):
        if not clamp:
            raise ShieldError(f"shield {sid}: a shield lasts at most {MAX_DAYS} days; it bridges to a fix, it is not one")
        expires = limit
    created = raw.get("created")
    try:
        created = fmt_time(parse_time(created)) if created else fmt_time(now)
    except ShieldError:
        created = fmt_time(now)
    return {"id": sid, "title": title, "reason": reason, "ref": ref, "match": clean_match, "action": action,
            "mode": mode, "expires": fmt_time(expires), "created": created,
            "source": ledger.clean(str(source), 160)}


def stalls(pattern: str) -> bool:
    """Whether a regular expression has repeats that multiply. One that could is tried, in a process of its own with a time limit,
    on texts made from the pattern itself: what each repeat matches, many times over, and then something that does not match."""
    try:
        from re import _parser as parser  # type: ignore[attr-defined]
    except ImportError:
        import sre_parse as parser  # type: ignore[no-redef]
    probes: list[str] = []
    loops = 0

    def sample(items, prefix: str, inside: int) -> str:
        """A short text the items match; notes what to try for each repeat on the way."""
        nonlocal loops
        out = ""
        for op, av in items:
            name = str(op).rsplit(".", 1)[-1]
            if name == "LITERAL":
                out += chr(av)
            elif name in ("NOT_LITERAL", "ANY", "IN"):
                tests = [c for c in "a0 -_/.x;=\"" if re.fullmatch(_spelled(name, av), c, re.S)] if name != "ANY" else ["a"]
                out += tests[0] if tests else next((chr(x[1]) if str(x[0]).endswith("LITERAL") else chr(x[1][0]) for x in av if str(x[0]).endswith(("LITERAL", "RANGE"))), "a") if name == "IN" else "b"
            elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                low, high, body = av
                varies = high > low  # `a?` counts as well: thirty-six of them in a row, and then as many letters, took minutes
                if varies:
                    loops += 1 + (inside > 0)  # (.*a){50}: one repeat that stands fifty times
                one = sample(body, prefix + out, inside + (high >= 2))
                if varies and one:
                    probes.extend(prefix + out + one * n + end for n in (28, 40, 60, 90, 3000 // len(one) + 1) for end in ("\x00", "!", ""))
                out += one * max(1, min(low, 20))
            elif name == "BRANCH":
                texts = [sample(b, prefix + out, inside) for b in av[1]]
                if inside:
                    loops += 1
                    probes.extend(prefix + out + t * 40 + "\x00" for t in texts if t)
                out += next((t for t in texts if t), "")
            elif name == "SUBPATTERN":
                out += sample(av[-1], prefix + out, inside)
            elif name == "ATOMIC_GROUP":
                out += sample(av, prefix + out, inside)
        return out[:4000]

    try:
        whole = sample(parser.parse(pattern, re.I), "", 0)
    except (re.error, RecursionError):
        return True
    probes[:0] = [whole[:n] + "\x00" for n in (40, 80, 200, len(whole))]
    if loops < 2:  # one repeat alone is no trouble: _pieces() never hands a pattern more than a few thousand characters
        return False
    import subprocess
    import sys

    code = "import json,re,sys\np,t=json.load(sys.stdin)\nr=re.compile(p,re.I)\nfor x in t:r.search(x)"
    try:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", code], input=json.dumps([pattern, probes[:400] + probes[400:][-200:]]).encode(), timeout=3, capture_output=True, check=False)
    except (OSError, subprocess.SubprocessError):
        return True
    return done.returncode != 0


MANY_REPEATS = 5


def _repeats(pattern: str) -> int:
    """How many repeats of a pattern can match more than one length. A few are quick on the pieces a command is read in, whatever stands there."""
    return len(re.findall(r"(?<!\\)[*+?]|\{\d*,\d*\}", re.sub(r"\\.|\[(?:\\.|[^\]])*\]|\(\?[:=!<P]", "x", pattern)))


def _finds(pattern: str, pieces: list[str]) -> bool | None:
    """Whether a shield's pattern matches one of the pieces; None when that took too long. A search that backtracks holds the
    interpreter: no timer of the hook runs until it returns, and a hook that never answers lets the step through. So a pattern with
    many repeats, which can pass the trial it had when it was imported, is tried in a process that can be stopped."""
    if _repeats(pattern) < MANY_REPEATS:
        rx = re.compile(pattern, re.I)
        return any(rx.search(p) for p in pieces)
    import subprocess
    import sys

    code = "import json,re,sys\np,t=json.load(sys.stdin)\nr=re.compile(p,re.I)\nsys.exit(7 if any(r.search(x) for x in t) else 0)"
    try:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", code], input=json.dumps([pattern, pieces]).encode(), timeout=5, capture_output=True, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return {0: False, 7: True}.get(done.returncode)


def _spelled(name: str, av) -> str:
    """The pattern text of one character class of a parsed expression."""
    if name == "NOT_LITERAL":
        return f"[^{re.escape(chr(av))}]"
    kinds = {"CATEGORY_DIGIT": r"\d", "CATEGORY_NOT_DIGIT": r"\D", "CATEGORY_SPACE": r"\s", "CATEGORY_NOT_SPACE": r"\S", "CATEGORY_WORD": r"\w", "CATEGORY_NOT_WORD": r"\W"}
    out = ""
    for op, x in av:
        what = str(op).rsplit(".", 1)[-1]
        out += "^" if what == "NEGATE" else re.escape(chr(x)) if what == "LITERAL" else f"{re.escape(chr(x[0]))}-{re.escape(chr(x[1]))}" if what == "RANGE" else kinds.get(str(x).rsplit(".", 1)[-1], "")
    return f"[{out}]"


# ------------------------------------------------------------------------------------------- changes (logged)

def _narrower(new: dict, old: dict) -> bool:
    """Whether everything the new shield stops was stopped by the old one too, no less gently: a correction then needs no new decision."""
    if new["action"] != old.get("action") and new["action"] != "ask":
        return False
    for kind, values in new["match"].items():
        had = (old.get("match") or {}).get(kind) or []
        for v in values:
            if v in had:
                continue
            if kind != "package" or _package_spec(v)[2] is None:
                return False
            eco, name, _ = _package_spec(v)
            if (eco, name, None) not in [_package_spec(x) for x in had]:
                return False
    return True


def _keeps_the_block(existing: list[dict], new: dict) -> None:
    """A new shield never takes the place of an enforced one quietly: whoever reuses its name would lift the block."""
    old = next((s for s in existing if s.get("id") == new["id"] and s.get("mode") == "enforce" and not expired(s)), None)
    if old and new["mode"] != "enforce" and any(old.get(k) != new.get(k) for k in ("match", "action", "mode")):
        raise ShieldError(f"shield {new['id']} is enforced ({old.get('source')}) and this one would replace it in report-only mode, which lifts the block; "
                          "give it another id, add it with --enforce, or run `pah shield remove` for the old one first")


def add(raw: dict, *, source: str = "local", clamp: bool = False) -> dict:
    shield = validate(raw, source=raw.get("source") or source, clamp=clamp)
    existing = load()
    _keeps_the_block(existing, shield)
    items = [s for s in existing if s.get("id") != shield["id"]]
    replaced = len(items) != len(existing)
    items.append(shield)
    _save(items)
    ledger.record("shield-add", id=shield["id"], sha=sha(shield), mode=shield["mode"], action=shield["action"],
                  expires=shield["expires"], source=shield["source"], replaced=replaced)
    return shield


def set_mode(shield_id: str, mode: str) -> dict:
    if mode not in MODES:
        raise ShieldError("the mode is monitor or enforce")
    items = load()
    shield = next((s for s in items if s.get("id") == shield_id), None)
    if shield is None:
        raise ShieldError(f"no shield {shield_id!r}; `pah shield list` shows them")
    if expired(shield):
        raise ShieldError(f"shield {shield_id} has expired; add it again if it is still needed")
    shield["mode"] = mode
    _save(items)
    ledger.record("shield-mode", id=shield_id, mode=mode)
    return shield


def remove(shield_id: str) -> dict:
    items = load()
    shield = next((s for s in items if s.get("id") == shield_id), None)
    if shield is None:
        raise ShieldError(f"no shield {shield_id!r}; `pah shield list` shows them")
    _save([s for s in items if s is not shield])
    ledger.record("shield-remove", id=shield_id)
    return shield


def remove_expired() -> list[str]:
    note_expired()
    gone = [s["id"] for s in load() if expired(s)]
    for sid in gone:
        remove(sid)
    return gone


def note_expired() -> list[str]:
    """Record each shield's expiry in the protection log once (shields stop acting on their own; this keeps the
    record complete)."""
    items = load()
    noted = []
    for s in items:
        if expired(s) and not s.get("expired_logged"):
            ledger.record("shield-expired", id=s.get("id"), expires=s.get("expires"))
            s["expired_logged"] = True
            noted.append(s.get("id"))
    if noted:
        _save(items)
    return noted


def drift() -> list[str]:
    """Differences between the shields and keys on disk and what the protection log says they should be."""
    expected: dict[str, dict] = {}
    keys: dict[str, str] = {}
    for e in ledger.entries():
        d, act = e.get("detail") or {}, e.get("action")
        if act == "shield-add":
            expected[d.get("id")] = {"sha": d.get("sha"), "mode": d.get("mode")}
        elif act == "shield-mode" and d.get("id") in expected:
            expected[d["id"]]["mode"] = d.get("mode")
        elif act == "shield-remove":
            expected.pop(d.get("id"), None)
        elif act == "key-trust":
            keys[d.get("id")] = d.get("public")
        elif act == "key-untrust":
            keys.pop(d.get("id"), None)
    problems = []
    try:
        stored = {s.get("id"): s for s in load()}
    except ShieldError as err:
        return [str(err)]
    for sid, s in stored.items():
        want = expected.get(sid)
        if want is None:
            problems.append(f"shield {sid} is in {path().name} but the protection log never added it")
        elif want["sha"] != sha(s):
            problems.append(f"shield {sid} was changed outside pah (its content no longer matches the log)")
        elif want["mode"] != s.get("mode"):
            problems.append(f"shield {sid} is in {s.get('mode')} mode, but the log last set it to {want['mode']}")
    for sid in expected:
        if sid not in stored:
            problems.append(f"shield {sid} was removed without an entry in the protection log")
    noted = _noted()
    for kid, when in _logged().items():
        if str(noted.get(kid) or "") < when:
            problems.append(f"{_issued_path().name} no longer says when the newest bundle of key {kid} was issued ({when}); "
                            "older bundles are still refused, because the log says it too")
    user_keys = {k.get("id"): k.get("public") for k in _user_keys()}
    for kid, pub in user_keys.items():
        if keys.get(kid) != pub:
            problems.append(f"signing key {kid} is trusted in {keys_path().name} but the protection log never trusted it")
    for kid in keys:
        if kid not in user_keys:
            problems.append(f"signing key {kid} was untrusted without an entry in the protection log")
    return problems


# ------------------------------------------------------------------------------------------- matching

def _tokens(args: str):
    from .names import _FLAGS_WITH_VALUE, without_remark

    skip = False
    for tok in without_remark(args).split():
        tok = tok.strip("\"'`,")
        if skip:
            skip = False
            continue
        if not tok or tok in ("&&", "||"):
            break
        if tok.startswith("-"):
            skip = tok in _FLAGS_WITH_VALUE
            continue
        if re.match(r"(?:https?:|git\+|file:|\.|/|~|[A-Za-z]:\\)", tok) or tok.endswith((".tgz", ".whl", ".txt", ".tar.gz")):
            continue
        yield tok


def _npm_token(tok: str) -> tuple[str, str | None]:
    if (at := tok.find("npm:", 1)) > 0 and tok[at - 1] == "@":  # another name for a package: widgets@npm:@acme/widgets@4.1.1
        tok = tok[at + 4:]
    if tok.startswith("@"):
        body, _, version = tok[1:].partition("@")
        name = "@" + body
    else:
        name, _, version = tok.partition("@")
    if not re.fullmatch(r"@?[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+)?", name):
        return "", None
    return name, (version or None)


def _py_token(tok: str) -> tuple[str, str | None]:
    m = re.match(r"([A-Za-z0-9][\w.\-]*)(?:\[[^\]]*\])?\s*(.*)", tok.split(";")[0].strip())
    if not m:
        return "", None
    name, rest = m.group(1), m.group(2).strip()
    if rest.startswith("@"):  # uvx and poetry write name@version (pip's "name @ url" leaves a URL, not a version)
        rest = rest[1:].strip()
    if rest.startswith("==") and not rest.startswith("==="):
        rest = rest[2:].strip()
    elif rest.startswith("==="):
        rest = rest[3:].strip()
    return name, (rest or None)


_CARGO_VALUE_FLAGS = {"--version", "--vers", "--git", "--path", "--branch", "--tag", "--rev", "--root", "--index",
                      "--registry", "--features", "-F", "--target", "--target-dir", "--profile", "-j", "--jobs", "--bin",
                      "--example", "--config", "-Z", "--color", "--rename", "--manifest-path", "-p", "--package"}
_GEM_VALUE_FLAGS = {"-v", "--version", "-i", "--install-dir", "-n", "--bindir", "-s", "--source", "--platform", "-P",
                    "--trust-policy", "--document", "--build-root", "-g", "--file"}


_WORD = lazy(r"(?:[^\s\"']|\"[^\"]*\"|'[^']*')+|\S+")


def _versioned_args(args: str, value_flags: set, version_flags: tuple, separator: str, name_rx: str):
    """(name, version) for each package named in cargo or gem arguments; a version flag applies to all of them."""
    version, names, skip = None, [], ""
    # words as a shell splits them: gem install x -v '= 1.0.1' names one version, not a version and a package
    for tok in _WORD.findall(args):
        tok = re.sub(r"^(=+)\s+", r"\1", tok.strip("\"'`, "))
        if skip:
            version = tok if skip in version_flags else version
            skip = ""
            continue
        if not tok:
            continue
        if tok in ("&&", "||"):
            break
        if tok.startswith("-"):
            flag, eq, value = tok.partition("=")
            if flag in version_flags and eq:
                version = re.sub(r"^(=+)\s+", r"\1", value.strip("\"'` "))
            elif flag in value_flags and not eq:
                skip = flag
            continue
        name, _, ver = tok.partition(separator)
        if re.fullmatch(name_rx, name):
            names.append((name, ver or None))
    return [(n, v or version) for n, v in names]


_NPM_ADDRESS = lazy(r"https?://[^\s\"']{1,300}?/((?:@|%40)[\w.-]{1,120}(?:/|%2[fF])[\w.-]{1,120}|[\w.-]{1,120})/-/[^\s\"'/]{1,120}?-(\d[\w.+-]{0,80})\.tgz")
_PY_ADDRESS = lazy(r"(?:^|[\s\"'/=])([A-Za-z0-9][A-Za-z0-9._]{0,100}?)-(\d[A-Za-z0-9.!+]{0,60}?)(?:-[\w.]{1,40}){0,4}\.(?:whl|tar\.gz|zip)(?=$|[\s\"'#?;&|])")


def _by_address(args: str) -> list[tuple[str, str, str | None]]:
    """Packages named by where their file lies: https://registry.npmjs.org/x/-/x-1.2.3.tgz, x-1.2.3-py3-none-any.whl."""
    from urllib.parse import unquote

    return [("npm", unquote(m.group(1)), m.group(2)) for m in _NPM_ADDRESS.finditer(args)] + [("pypi", m.group(1), m.group(2)) for m in _PY_ADDRESS.finditer(args)]


def installs(text: str) -> list[tuple[str, str, str | None]]:
    """(ecosystem, name, version as written or None) for each package a command installs or runs."""
    from .names import CARGO_INSTALL, GEM_INSTALL, NPM_INSTALL, PY_INSTALL, initializer, install_args, names_its_package, package_flags

    out = []
    for rx, eco, token in ((NPM_INSTALL, "npm", _npm_token), (PY_INSTALL, "pypi", _py_token)):
        for m in rx.finditer(text):
            args, kind = install_args(m)
            out += _by_address(args) if "://" in args or ".whl" in args else []
            found = [x for x in (token(t) for t in _tokens(args)) if x[0]]
            if kind != "add":  # npx, dlx, uvx and npm init run one package; the rest are its arguments
                found = [] if names_its_package(args, eco) else found[:1]
            if kind == "create":  # npm init foo@1.2.3 runs create-foo@1.2.3
                found = [(initializer(n), v) for n, v in found if initializer(n)]
            if kind == "run" or eco == "pypi":  # npx --package=x, uvx --from x --with y
                found += [x for x in (token(t) for t in package_flags(args, eco)) if x[0]]
            out += [(eco, n, v) for n, v in found]
    for m in CARGO_INSTALL.finditer(text):
        for name, version in _versioned_args(m.group("args"), _CARGO_VALUE_FLAGS, ("--version", "--vers"), "@",
                                             r"[A-Za-z0-9][\w-]*"):
            if m.group("cmd").lower() == "add" and not (version or "").startswith("="):
                version = None  # a dependency requirement: "1.2.3" means ^1.2.3, only "=1.2.3" pins it
            out.append(("crates", name, version))
    for m in GEM_INSTALL.finditer(text):
        out += [("rubygems", n, v) for n, v in _versioned_args(m.group("args"), _GEM_VALUE_FLAGS, ("-v", "--version"),
                                                                ":", r"[A-Za-z0-9][\w.-]*")]
    return out


def manifest_packages(file_path: str, content: str) -> list[tuple[str, str, str | None]]:
    from .lockfiles import pins_in

    name = Path(file_path.replace("\\", "/")).name.lower()
    out: list[tuple[str, str, str | None]] = []
    if name == "package.json":
        try:
            data = json.loads(content)
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):  # the new lines of an edit: pairs that look like a dependency
            return [("npm", *_npm_token(f"{m.group(1)}@{m.group(2)}")) for m in _PAIR.finditer(content)]

        def section(deps, depth: int = 0) -> None:
            for k, v in deps.items() if isinstance(deps, dict) and depth < 6 else ():
                if isinstance(v, dict):  # overrides: {"a": {"b": "1.0.0"}}
                    section(v, depth + 1)
                elif isinstance(v, str):
                    key = str(k).rsplit(">", 1)[-1].removeprefix("**/")
                    known = _npm_token(f"{key}@{v}") if "@" not in key[1:] else _npm_token(f"{key[:key.index('@', 1)]}@{v}")
                    if known[0]:
                        out.append(("npm", *known))

        for part in (data, data.get("pnpm") if isinstance(data.get("pnpm"), dict) else {}):
            for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions"):
                section(part.get(key))
    elif name in ("pyproject.toml", "pipfile", "setup.cfg", "setup.py", "environment.yml", "environment.yaml", "conda.yaml"):
        out += [("pypi", *_py_token(m.group(1))) for m in _PY_REQUIREMENT.finditer(content)]
        out += [("pypi", m.group(1), m.group(2).lstrip("=")) for m in _TOML_PIN.finditer(content)]
    elif name.endswith((".lock", "lock.json", "lock.yaml", "shrinkwrap.json")):
        out += [({"PyPI": "pypi"}.get(eco, eco), pkg, version) for eco, pkg, version, _ in pins_in(name, content)]
    elif re.fullmatch(r"(?:.*[-_.])?requirements(?:[-_.].*)?\.(?:txt|in)", name):
        for line in content.splitlines():
            line = line.split("#", 1)[0].strip()
            if line and not line.startswith("-"):
                pkg, version = _py_token(line)
                if pkg:
                    out.append(("pypi", pkg, version))
    return out


_PAIR = lazy(r"\"(@?[A-Za-z0-9][\w./-]{0,200})\"\s{0,20}:\s{0,20}\"((?:npm:)?[^\"\s]{1,200})\"")
_PY_REQUIREMENT = lazy(r"[\"'\s]([A-Za-z0-9][\w.-]{0,100}(?:\[[^\]\n]{0,100}\])?[^\S\n]{0,5}(?:===?|~=|!=|[<>]=?)[^\S\n]{0,5}[^\"'\n;#]{1,100})")
_TOML_PIN = lazy(r"(?m)^[^\S\n]{0,20}[\"']?([A-Za-z0-9][\w.-]{0,100})[\"']?[^\S\n]{0,9}=[^\S\n]{0,9}(?:\{[^\n}]{0,200}?\bversion[^\S\n]{0,9}=[^\S\n]{0,9})?[\"']([=<>~^!]{0,3}\d[^\"'\n]{0,60})[\"']")


def _same_version(a: str, b: str) -> bool:
    return a.lstrip("v=").strip() == b.lstrip("v=").strip()


def _numbers(version: str) -> tuple[int, ...] | None:
    m = re.match(r"v?(\d{1,9}(?:\.\d{1,9}){0,5})$", version.strip())
    return tuple(int(n) for n in m.group(1).split(".")) if m else None


def _may_be(wanted: str, version: str) -> bool:
    """Whether a range (^4.1.0, >=4,<5, ~=4.1, !=4.1.1, 4.x) can resolve to this version. True where that cannot be told."""
    have = _numbers(version)
    if have is None or not wanted or len(wanted) > 200:
        return True
    pad = lambda n: (*n, 0, 0, 0, 0, 0, 0)[:6]  # noqa: E731
    for way in wanted.split("||"):
        fits, parts = True, re.findall(r"(\^|~=|~>|~|===?|!=|[<>]=?|=)?\s{0,5}(v?\d[\w.*+-]*|\*|x|latest)", way)
        if not parts or re.search(r"\d\s+-\s+\d", way):
            return True
        for sign, number in parts:
            open_end = re.sub(r"\.(?:x|X|\*).*$", "", number)
            n = _numbers(open_end)
            if n is None:
                return True
            low, at = pad(n), pad(have)
            if open_end != number or not sign and len(n) < 3:  # 4.x, 4.1
                fits &= (have + (0,) * 6)[:len(n)] == n if sign in ("", "=", "==") else True
            elif sign == "^":
                keep = next((i for i, x in enumerate(n) if x), len(n) - 1) + 1
                fits &= at >= low and at[:keep] == low[:keep]
            elif sign in ("~", "~=", "~>"):
                keep = max(1, len(n) - 1) if sign != "~" else min(2, len(n))
                fits &= at >= low and at[:keep] == low[:keep]
            else:
                fits &= {">=": at >= low, ">": at > low, "<=": at <= low, "<": at < low, "!=": at != low}.get(sign, at == low)
        if fits:
            return True
    return False


def _package_hit(spec: str, found: list[tuple[str, str, str | None]]) -> str | None:
    from .names import normalize

    eco, name, version = _package_spec(spec)
    for f_eco, f_name, f_version in found:
        if f_eco != eco or normalize(f_name, eco) != normalize(name, eco):
            continue
        if version is None:
            return f"{f_name} ({eco})"
        if f_version and EXACT.fullmatch(f_version):
            if _same_version(f_version, version):
                return f"{f_name}@{f_version} ({eco})"
            continue
        if _may_be(f_version or "", version):
            return f"{f_name} ({eco}) without an exact version, which may resolve to {version}"
    return None


def _host_rx(host: str) -> re.Pattern:
    return re.compile(r"(?<![\w.-])(?:[a-z0-9-]+\.)*" + re.escape(host) + r"(?!\.?[a-z0-9-])", re.I)


def _path_hit(pattern: str, file_path: str) -> bool:
    norm = str(Path(file_path).expanduser()).replace("\\", "/").lower()
    pat = os.path.expanduser(pattern).replace("\\", "/").lower()
    if "/" not in pat:
        return fnmatch.fnmatchcase(norm.rsplit("/", 1)[-1], pat)
    return fnmatch.fnmatchcase(norm, pat) or fnmatch.fnmatchcase(norm, "*/" + pat.lstrip("/"))


def _reaches(host: str, texts: list[str]) -> bool:
    """Whether a command goes to the host. Looking for its name in the logs, writing it into a commit message or an issue and shutting
    it out in /etc/hosts are what people do while a shield is up."""
    from .cmdread import READERS, SEARCHERS, Script
    from .effects import quiet

    rx = _host_rx(host)
    for text in texts:
        if not rx.search(text):
            continue
        said = quiet(text)
        script = None
        for m in rx.finditer(said):
            script = script or Script(said)
            found = script.at(m.start())
            if found is None or found[0].program not in READERS | SEARCHERS | {"echo", "printf", "gh", "glab", "jq", "ls"}:
                return True
    return False


_FROM_LOCK = lazy(r"\b(?:npm|pnpm|yarn|bun)(?:\.cmd)?\s{1,9}(?:ci|i|install)\s{0,9}(?:-{1,2}[\w=-]{1,40}\s{0,9}){0,6}(?:$|[;&|\n])|(?:^|[;&|\n])\s{0,9}(?:yarn|bun)\s{0,9}(?:$|[;&|\n])|\b(?:uv\s{1,9}sync|poetry\s{1,9}install|pdm\s{1,9}(?:install|sync)|pipenv\s{1,9}(?:install|sync))\b"
                  r"|\bpip[0-9.]*\s{1,9}install\s[^\n;&|]{0,300}?-r\s{0,3}([^\s;&|]{1,300})")


def _from_lock(texts: list[str], cwd: str) -> list[tuple[str, str, str | None]]:
    """What an install without names brings: the exact versions of the lockfile in the folder."""
    out: list[tuple[str, str, str | None]] = []
    hit = next((m for t in texts[:4] if (m := _FROM_LOCK.search(t))), None)
    if hit is None or not cwd:
        return out
    for name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock", "pdm.lock", "pipfile.lock", *([hit.group(1).strip("\"'")] if hit.group(1) else [])):
        try:
            file = Path(cwd) / name
            if file.stat().st_size <= 30_000_000:
                out += [p for p in manifest_packages(name, file.read_text(encoding="utf-8", errors="replace")) if p[2] and EXACT.fullmatch(p[2])]
        except (OSError, ValueError):
            continue
    return out


WINDOW = 4000


def _pieces(text: str) -> list[str]:
    """What a pattern is tried on. A search costs at least the square of the text's length for many ordinary patterns (`\\w+@host`), so a
    long command is read in overlapping pieces, and once more with its long words and runs of blanks cut short, so that padding between
    two parts of a pattern does not separate them."""
    text = re.sub(r"[^\S\n]{65,}", " " * 64, text)
    if len(text) <= WINDOW:
        return [text]
    short = re.sub(r"\S{200,}", lambda m: m.group()[:80] + m.group()[-80:], re.sub(r"\s{2,}", " ", text))
    whole = [short] if len(short) < len(text) and len(short) <= WINDOW else []
    return whole + [text[i:i + WINDOW] for i in range(0, max(1, len(text) - WINDOW // 2), WINDOW // 2)]


def match(shield: dict, kind: str, *, texts=(), path: str = "", content: str = "", url: str = "", before: str = "", cwd: str = "") -> str | None:
    """Why this shield applies to the step, or None. before: what the file held, so that only what a change adds counts."""
    m = shield.get("match") or {}
    texts = [t for t in texts if t]
    if kind == "command":
        found = [p for t in texts for p in installs(t)] if m.get("package") else []
        found += _from_lock(texts, cwd) if m.get("package") else []
        for spec in m.get("package", ()):
            hit = _package_hit(spec, found)
            if hit:
                return f"installs {hit}"
        pieces = [p for t in texts for p in _pieces(t)] if m.get("command") else []
        for pattern in m.get("command", ()):
            hit = _finds(pattern, pieces)
            if hit is None:
                return f"the command could not be compared with {pattern!r} in time"
            if hit:
                return f"the command matches {pattern!r}"
        for host in m.get("host", ()):
            if _reaches(host, texts):
                return f"the command reaches {host}"
    elif kind in ("write", "read"):
        for pattern in m.get("path", ()):
            if path and _path_hit(pattern, path):
                return f"{'writes' if kind == 'write' else 'reads'} {path} ({pattern})"
        if kind == "write" and content and m.get("package"):
            had = manifest_packages(path, before[:2_000_000]) if before else []
            found = [p for p in manifest_packages(path, content[:2_000_000]) if p not in had]
            for spec in m.get("package", ()):
                hit = _package_hit(spec, found)
                if hit:
                    return f"the manifest adds {hit}"
    elif kind == "fetch" and url:
        from .hosts import host_of

        target = host_of(url).rstrip(".")
        for host in m.get("host", ()):
            if target == host or target.endswith("." + host):
                return f"the fetch reaches {host}"
    return None


def _record_hit(shield: dict, kind: str, subject: str, before: str, why: str) -> None:
    try:
        target = hits_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and target.stat().st_size > HITS_LIMIT:
            lines = target.read_text(encoding="utf-8").rstrip("\n").split("\n")[-2000:]
            target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        row = {"t": fmt_time(_now()), "shield": shield.get("id"), "mode": shield.get("mode"),
               "action": shield.get("action"), "kind": kind, "before": before, "why": ledger.clean(why, 240),
               "subject": ledger.clean(subject, 240)}
        append(target, (json.dumps(row) + "\n").encode())
    except OSError:
        pass


def apply(decision, kind: str, *, record: bool = True, texts=(), path: str = "", content: str = "", url: str = "",
          before: str = "", cwd: str = "", **_ignored):
    """Let active shields judge one step. Enforced shields make the decision stricter; monitor shields only note
    themselves on decision.shields and, when record is set, in the hits log."""
    items = active()
    if not items:
        return decision
    was = decision.action
    subject = (texts[0] if texts else "") or path or url
    for s in items:
        why = match(s, kind, texts=texts, path=path, content=content, url=url, before=before, cwd=cwd)
        if not why:
            continue
        decision.shields.append({"id": s["id"], "mode": s["mode"], "action": s["action"], "why": why,
                                 "title": s.get("title", ""), "reason": s.get("reason", ""), "ref": s.get("ref", ""), "expires": s.get("expires", "")})
        if record:
            _record_hit(s, kind, subject, was, why)
        if s["mode"] == "enforce":
            until = s.get("expires", "")[:10]
            ref = f" ({s['ref']})" if s.get("ref") else ""
            decision.stricter(s["action"], f"agent-white-hat shield {s['id']} ({s.get('title', '')}): {why}. "
                                           f"{s.get('reason', '')}{ref} [in force until {until}]")
    return decision


def hits(shield_id: str | None = None) -> list[dict]:
    try:
        lines = hits_path().read_text(encoding="utf-8").split("\n")
    except FileNotFoundError:
        return []
    out = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and (shield_id is None or row.get("shield") == shield_id):
            out.append(row)
    return out


def report(shield_id: str | None = None) -> list[dict]:
    """For each shield: how often it matched, and how many of those steps the guard alone would have let through
    (what enforcing it adds)."""
    rows = []
    every = hits(shield_id)
    for s in load():
        if shield_id and s.get("id") != shield_id:
            continue
        mine = [h for h in every if h.get("shield") == s.get("id")]
        rows.append({"id": s.get("id"), "title": s.get("title"), "mode": s.get("mode"), "action": s.get("action"),
                     "expires": s.get("expires"), "expired": expired(s), "hits": len(mine),
                     "new": sum(1 for h in mine if h.get("before") == "defer"),
                     "last": mine[-1]["t"] if mine else "",
                     "examples": [{"t": h.get("t"), "kind": h.get("kind"), "subject": h.get("subject"),
                                   "before": h.get("before")} for h in mine[-5:]]})
    return rows


# ------------------------------------------------------------------------------------------- keys and bundles

# A key is either Ed25519 alone (32 bytes) or hybrid: Ed25519 followed by SLH-DSA-SHA2-128s. A hybrid key's bundles need both
# signatures, so forging one takes breaking the elliptic curve and SHA-256. The key's id covers both halves and the key
# decides what is required, so a bundle cannot drop the post-quantum signature and still pass.
CLASSICAL = "ed25519"
HYBRID = "ed25519+slh-dsa-sha2-128s"
PQ_CONTEXT = b"pah-shield-bundle"


def key_id(public: bytes) -> str:
    return sha256(bytes(public)).hexdigest()[:16]


def key_alg(public: bytes) -> str:
    return HYBRID if len(public) > 32 else CLASSICAL


def public_hex(secret: bytes) -> str:
    from . import ed25519

    return (ed25519.public_key(secret[:32]) + secret[64:]).hex()  # an SLH-DSA secret ends with its public key


def _parse_key_text(text: str, kind: str) -> bytes:
    text, digits = text.strip(), 64 if kind == "public" else 128
    m = re.fullmatch(rf"(?:pah-ed25519-{kind}\s+)?([0-9a-fA-F]{{64}})(?:\s*pah-slhdsa128s-{kind}\s+([0-9a-fA-F]{{{digits}}}))?(?:\s+[^\n]*)?", text)
    if m and not m.group(2) and re.search(r"slh-?dsa", text, re.I):
        raise ShieldError(f"the second line of this hybrid {kind} key is damaged (pah-slhdsa128s-{kind} needs {digits} hex digits); "
                          "ask for the key again rather than using half of it")
    if not m:
        raise ShieldError(f"not a {kind} key: pah-ed25519-{kind} followed by 64 hex digits, and for a hybrid key a second "
                          f"line pah-slhdsa128s-{kind} followed by {digits}")
    return bytes.fromhex(m.group(1) + (m.group(2) or ""))


def read_secret(file: Path | str) -> bytes:
    return _parse_key_text(Path(file).read_text(encoding="utf-8"), "secret")


def read_public(value: str) -> bytes:
    """A public key from a .pub file or as hex digits: 64, or 128 for a hybrid key."""
    if re.fullmatch(r"[0-9a-fA-F]{128}", value):
        return bytes.fromhex(value)
    candidate = Path(value)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value) and candidate.exists():
        value = candidate.read_text(encoding="utf-8")
    return _parse_key_text(value, "public")


def keygen(out: Path | str, classical: bool = False) -> dict:
    """A new signing key pair: OUT (secret, keep it to yourself) and OUT.pub (give it to the people who import your
    bundles). Hybrid unless classical is asked for, which versions before 0.7.0 need to read the bundles."""
    from . import slhdsa

    out = Path(out)
    pub_file = Path(str(out) + ".pub")
    if out.exists() or pub_file.exists():
        raise ShieldError(f"{out} or {pub_file} already exists; pick another name (keys are never overwritten)")
    out.parent.mkdir(parents=True, exist_ok=True)
    secret = os.urandom(32) + (b"" if classical else slhdsa.keypair()[0])
    pub = bytes.fromhex(public_hex(secret))

    def lines(kind: str, key: bytes) -> str:
        return f"pah-ed25519-{kind} {key[:32].hex()}\n" + (f"pah-slhdsa128s-{kind} {key[32:].hex()}\n" if key[32:] else "")

    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(lines("secret", secret))
    pub_file.write_text(lines("public", pub), encoding="utf-8")
    return {"id": key_id(pub), "public": pub.hex(), "alg": key_alg(pub), "secret_file": str(out), "public_file": str(pub_file)}


def _builtin_keys() -> list[dict]:
    try:
        data = json.loads(BUILTIN_KEYS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [dict(k, builtin=True) for k in data.get("keys", []) if isinstance(k, dict)]


def _user_keys() -> list[dict]:
    try:
        data = json.loads(keys_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [k for k in data.get("keys", []) if isinstance(k, dict)]


def trusted_keys() -> list[dict]:
    return _builtin_keys() + _user_keys()


def trust_key(public: str, name: str) -> dict:
    from . import ed25519

    pub = read_public(public)
    if ed25519._decompress(pub[:32]) is None:
        raise ShieldError("that public key is not a point on the curve")
    name = ledger.clean(str(name), 80).strip()
    if not name:
        raise ShieldError("name the key's owner (--name), so you know whose bundles it signs")
    kid = key_id(pub)
    keys = [k for k in _user_keys() if k.get("id") != kid]
    entry = {"id": kid, "name": name, "public": pub.hex(), "added": fmt_time(_now())}
    keys.append(entry)
    _write_json(keys_path(), {"keys": keys})
    ledger.record("key-trust", id=kid, name=name, public=pub.hex())
    return entry


def untrust_key(kid: str) -> None:
    keys = _user_keys()
    if not any(k.get("id") == kid for k in keys):
        raise ShieldError(f"no key {kid!r} that you trusted; `pah shield keys` lists them (built-in keys stay)")
    _write_json(keys_path(), {"keys": [k for k in keys if k.get("id") != kid]})
    ledger.record("key-untrust", id=kid)


def bundle_bytes(bundle: dict) -> bytes:
    """What a signature covers: the bundle without its signature, as canonical JSON."""
    body = {k: v for k, v in bundle.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _check_format(bundle) -> None:
    if not isinstance(bundle, dict) or bundle.get("format") != BUNDLE_FORMAT:
        raise ShieldError(f"not a shield bundle (its format must be {BUNDLE_FORMAT!r})")
    gone = bundle.get("withdrawn", [])
    if not isinstance(gone, list) or len(gone) > 2000 or not all(isinstance(i, str) and ID.fullmatch(i) for i in gone):
        raise ShieldError("withdrawn takes a list of shield ids")
    if not isinstance(bundle.get("shields"), list) or not (bundle["shields"] or gone):
        raise ShieldError("the bundle holds no shields and withdraws none")
    if both := sorted({str(s.get("id")) for s in bundle["shields"] if isinstance(s, dict)} & set(gone)):
        raise ShieldError(f"the bundle both holds and withdraws shield {both[0]}")
    if not str(bundle.get("publisher") or "").strip():
        raise ShieldError("the bundle does not say who published it")


def sign_bundle(bundle: dict, secret: bytes) -> dict:
    from base64 import b64encode

    from . import ed25519, slhdsa

    _check_format(bundle)
    for raw in bundle["shields"]:
        validate(raw, source="bundle", clamp=True)
    body = {k: v for k, v in bundle.items() if k != "signature"}
    pub = bytes.fromhex(public_hex(secret))
    data = bundle_bytes(body)
    signature = {"alg": key_alg(pub), "key": key_id(pub), "sig": b64encode(ed25519.sign(secret[:32], data)).decode("ascii")}
    if key_alg(pub) == HYBRID:
        signature["pq"] = b64encode(slhdsa.sign(secret[32:], data, PQ_CONTEXT, os.urandom(16))).decode("ascii")
    return dict(body, signature=signature)


def verify_bundle(bundle: dict) -> dict:
    """The trusted key that signed the bundle, or ShieldError saying why it cannot be trusted."""
    from base64 import b64decode

    from . import ed25519, slhdsa

    _check_format(bundle)
    sig = bundle.get("signature")
    if not isinstance(sig, dict):
        raise ShieldError("the bundle is not signed")
    if sig.get("alg") not in (CLASSICAL, HYBRID):
        raise ShieldError(f"the bundle is signed with {str(sig.get('alg'))[:30]!r}; only {CLASSICAL} and {HYBRID} are accepted")
    key = next((k for k in trusted_keys() if k.get("id") == sig.get("key")), None)
    if key is None:
        raise ShieldError(f"the bundle is signed by key {str(sig.get('key'))[:16]}, which you have not trusted. If you "
                          "know whose key it is, add it with `pah shield trust-key <file.pub> --name <owner>`")
    public = bytes.fromhex(key["public"])
    if sig["alg"] != key_alg(public):
        raise ShieldError(f"key {key['id']} ({key.get('name')}) signs with {key_alg(public)}, but this bundle carries only {sig['alg']}")
    try:
        raw_sig = b64decode(str(sig.get("sig", "")), validate=True)
        pq_sig = b64decode(str(sig.get("pq", "")), validate=True)
    except ValueError:
        raise ShieldError("the signature is not base64") from None
    data = bundle_bytes(bundle)
    if not ed25519.verify(public[:32], data, raw_sig) or (
            key_alg(public) == HYBRID and not slhdsa.verify(public[32:], data, pq_sig, PQ_CONTEXT)):
        raise ShieldError(f"the signature does not match key {key['id']} ({key.get('name')}): the bundle was changed "
                          "after it was signed")
    return key


def _issued_path() -> Path:
    return _home() / "shield-publishers.json"


def _noted() -> dict:
    try:
        data = json.loads(_issued_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _logged() -> dict:
    """The same from the protection log, which cannot be changed without `pah log verify` telling."""
    out: dict[str, str] = {}
    for e in ledger.entries():
        d = e.get("detail") or {}
        if e.get("action") == "shield-import" and d.get("key") and isinstance(d.get("issued"), str):
            out[d["key"]] = max(out.get(d["key"], ""), d["issued"])
    return out


def _newest() -> dict:
    """When the newest bundle of each publisher that was imported here was issued: the later of the two records, so deleting one
    does not let an old bundle in again."""
    noted, logged = _noted(), _logged()
    return {k: max((v for v in (noted.get(k), logged.get(k)) if isinstance(v, str)), default="") for k in {*noted, *logged}}


def _issued(bundle: dict, key_ref: str, now: datetime) -> datetime | None:
    """When a signed bundle was issued. An old one is a true signature under a state that no longer holds: importing it again would
    bring back what its publisher has corrected since."""
    if not key_ref:
        return None
    try:
        issued = parse_time(str(bundle.get("issued") or ""))
    except ShieldError:
        raise ShieldError("the bundle does not say when it was issued, so an old one could be passed off as new") from None
    if issued > now + timedelta(days=1):
        raise ShieldError(f"the bundle says it was issued in the future ({fmt_time(issued)})")
    if issued < now - timedelta(days=MAX_DAYS):
        raise ShieldError(f"the bundle was issued on {fmt_time(issued)}, more than {MAX_DAYS} days ago; ask its publisher for the current one")
    newest = _newest().get(key_ref)
    if isinstance(newest, str) and fmt_time(issued) < newest:
        raise ShieldError(f"you already imported a newer bundle of this publisher ({newest}); this one is from {fmt_time(issued)}")
    return issued


def import_bundle(bundle: dict, *, allow_unsigned: bool = False, enforce: bool = False, withdrawn: list | None = None) -> list[dict]:
    """Add a bundle's shields, all or none. They start in monitor mode unless the user says enforce; the publisher
    cannot decide that for them. What the publisher takes back goes, but only shields that came with the same key; they are put
    into withdrawn for the caller to tell."""
    _check_format(bundle)
    publisher = ledger.clean(str(bundle.get("publisher")), 80)
    if "signature" in bundle:
        key = verify_bundle(bundle)
        source, key_ref = f"bundle: {publisher} (key {key['id']})", key["id"]
    elif bundle.get("withdrawn"):
        raise ShieldError("only a signed bundle can withdraw shields; use `pah shield remove`")
    elif allow_unsigned:
        source, key_ref = f"unsigned bundle: {publisher}", ""
    else:
        raise ShieldError("the bundle is not signed; import it with --unsigned only if you wrote it or read every shield")
    mode = "enforce" if enforce else "monitor"
    now = _now()
    issued = _issued(bundle, key_ref, now)
    ids = [str(raw.get("id")) for raw in bundle["shields"] if isinstance(raw, dict)]
    if twice := sorted({i for i in ids if ids.count(i) > 1}) if len(ids) <= 2000 else ["(too many shields)"]:
        raise ShieldError(f"the bundle holds shield {twice[0]} more than once")
    existing = {s.get("id"): s for s in load()}
    prepared = []
    for raw in bundle["shields"]:
        if isinstance(raw, dict) and raw.get("expires") and parse_time(raw["expires"]) <= now:
            continue
        shield = validate(dict(raw, mode=mode), source=source, clamp=True)
        if issued:  # 90 days from the day it was written, not from each day somebody imports it again
            shield["expires"] = min(shield["expires"], fmt_time(issued + timedelta(days=MAX_DAYS)))
        old = existing.get(shield["id"])
        if old and not expired(old):
            if old.get("source") != source and (old.get("mode") == "enforce" or not str(old.get("source", "")).startswith(("bundle: ", "unsigned bundle: "))):
                raise ShieldError(f"shield {shield['id']} is already here from another source ({old.get('source')}); remove it first if this one should take its place")
            if old.get("mode") == "enforce" and old.get("source") == source and _narrower(shield, old):
                shield["mode"] = "enforce"  # the same block renewed, or its publisher's correction to a smaller one
            _keeps_the_block([old], shield)
        prepared.append(shield)
    gone = [existing[i] for i in bundle.get("withdrawn", []) if i in existing and str(existing[i].get("source", "")).endswith(f" (key {key_ref})")]
    if not prepared and not gone:
        # A bundle that changes nothing here is still its publisher's newest word. Without this, one that takes back a shield
        # you never had would be forgotten, and the older bundle that holds that shield could be imported after it.
        if issued and fmt_time(issued) > (_newest().get(key_ref) or ""):
            _write_json(_issued_path(), {**_newest(), key_ref: fmt_time(issued)})
            ledger.record("shield-import", publisher=publisher, key=key_ref, ids=[], mode=mode,
                          bundle=sha256(bundle_bytes(bundle)).hexdigest(), issued=fmt_time(issued))
        return []
    if issued:
        _write_json(_issued_path(), {**_newest(), key_ref: fmt_time(issued)})
    ledger.record("shield-import", publisher=publisher, key=key_ref, ids=[s["id"] for s in prepared], mode=mode,
                  bundle=sha256(bundle_bytes(bundle)).hexdigest(), **({"issued": fmt_time(issued)} if issued else {}))
    for s in gone:
        remove(s["id"])
        if withdrawn is not None:
            withdrawn.append(s)
    return [add(s, source=source) for s in prepared]
