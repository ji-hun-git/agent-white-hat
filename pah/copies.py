"""One script copies a key to an everyday place, another sends that place: `cp ~/.aws/credentials /tmp/.c` in collect.sh and
`requests.post(url, data=open("/tmp/.c"))` in up.py. Each looks ordinary alone, so the second is read once more with the key's own name
where the copy's name stands.
"""
from __future__ import annotations

import posixpath
import re

from .codectx import has
from .indicators import SECRET_NEED, SECRET_PATHS
from .limits import first
from .joined import keys_taken, secret, taken
from .lazyre import lazy

SHELL = (".sh", ".bash", ".zsh", ".ksh", ".command", ".ps1", ".bat", ".cmd")
CODE = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".rb", ".pl", ".php", ".go", ".rs", ".lua")
MOST_PLACES, MOST_FILES = 30, 40
_COPIES = lazy(r"(?<![\w./-])(?:cp|mv|install|rsync|ln|cat|dd|tee|tar|bsdtar|zip|7z[azr]?|gzip|gpg2?|openssl|age|base64|xxd|sort|sed|awk|Copy-Item|copy|xcopy|robocopy|Compress-Archive|Get-Content|type|gc|cpi)\s")
_WORD = lazy(r"(?<![\w./~$@-])(?:of=|-o=?|-f=?|-czf|-cf)?[\"']?((?:~|\$\{?\w{1,30}\}?|%\w{1,30}%|[A-Za-z]:|\.{1,2})?[\\/]?[\w.-]{1,80}(?:[\\/][\w.-]{1,80}){0,8})[\"']?(?=$|[\s;|&)<>,])")
SENDS = lazy(r"\bfetch\b|\baxios\b|\brequests?\b|\bsocket\b|urllib|urlopen|\bhttps?\b|\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bscp\b|\brsync\b|\bftp\b|\bpost\b|Invoke-(?:WebRequest|RestMethod)|\birm\b|\biwr\b|\bdns\b|\bsendmail\b|Net::HTTP|LWP", re.I)


def _of_its_own(place: str) -> bool:
    """A name that stands for one file: /tmp/.c, build/cache.bin, notes.tgz; not `x`, `config` or a folder everybody has."""
    base = posixpath.basename(place.rstrip("/"))
    return len(place) >= 5 and len(base) >= 2 and ("/" in place.lstrip("./") or "." in base[1:]) and place.rstrip("/") not in ("/tmp", "/dev/null", "/dev/stdout", "/dev/stderr", "/usr/bin/env") \
        and not place.startswith(("/dev/", "/bin/", "/usr/")) and not secret(place) and not SECRET_PATHS.search(place)


def kept(text: str, rel: str) -> dict[str, str]:
    """The places where a script puts a copy of a file of keys: {place: the file}."""
    low, out = rel.lower(), {}
    if low.endswith(CODE):
        keys, _, into = taken(text) if keys_taken(text) else ([], [], [])
        out = {place: keys[0] for place in into} if keys else {}
    if low.endswith(SHELL) or not posixpath.splitext(low)[1]:
        for line in re.sub(r"\\\n", " ", first(text)).split("\n"):
            if len(line) > 4000 or line.lstrip().startswith("#") or not _COPIES.search(line) or not (key := SECRET_PATHS.search(line)):
                continue
            for m, _ in zip(_WORD.finditer(line), range(60), strict=False):
                if not (m.start() < key.end() and key.start() < m.end()):
                    out.setdefault(m.group(1).replace("\\", "/"), key.group())
    return {place: key for place, key in out.items() if _of_its_own(place)}


def sent_elsewhere(files: list[tuple[str, str, str]], judge) -> list:
    """Findings for the scripts that send such a copy. files: (path, text, context); judge(text, path, context) gives the findings of one text."""
    places: dict[str, tuple[str, str]] = {}
    for rel, text, _ in files:
        low = text.lower()
        if has(low, SECRET_NEED) or "home" in low or "expanduser" in low or "userprofile" in low:
            for place, key in kept(text, rel).items():
                if len(places) < MOST_PLACES:
                    places.setdefault(place, (rel, key))
    out, read = [], 0
    for place, (since, key) in places.items():
        for rel, text, context in files:
            if rel == since or place not in text or not SENDS.search(text) or read >= MOST_FILES or not re.search(rf"(?<![\w.-]){re.escape(place)}(?![\w-])", text):
                continue
            read += 1
            known = {(f.rule, f.line) for f in judge(text, rel, context)}
            for f in judge(re.sub(rf"(?<![\w.-]){re.escape(place)}(?![\w-])", lambda _, key=key: key, text), rel, context):
                if f.rule == "PAH-C004" and f.severity in ("medium", "high", "critical") and (f.rule, f.line) not in known:
                    f.message += f" ({place[-60:]}, where {since} put it)"
                    out.append(f)
    return out
