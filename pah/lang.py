"""The language a person is answered in: English or Korean.

--lang decides, then PAH_LANG, then the variables other programs use, then what Windows or macOS is set to.
What programs read is the same in every language: JSON, SARIF, exit codes and the names of rules. So is what an agent reads; a question to the
person in front of it is in theirs (asking.py).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

KNOWN = ("en", "ko")
DATA = Path(__file__).with_name("data")

_now = "en"  # what say() answers in; the command line sets it, a hook only for the words of a question, and an MCP server never
_tables: dict[str, dict] = {}


def system() -> str:
    for key in ("PAH_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        if said := os.environ.get(key, "").strip():
            return "ko" if said.lower().startswith("ko") else "en"
    try:
        if sys.platform == "win32":
            import ctypes

            return "ko" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x12 else "en"
        if sys.platform == "darwin":  # an app started from the Dock has no LANG to hand on to its hooks
            import plistlib

            with open(Path.home() / "Library/Preferences/.GlobalPreferences.plist", "rb") as settings:
                return "ko" if str(plistlib.load(settings)["AppleLanguages"][0]).startswith("ko") else "en"
    except Exception:  # noqa: BLE001 - where the system does not say, English is an answer
        pass
    return "en"


def speak(name: str) -> None:
    global _now
    _now = name if name in KNOWN else "en"


def now() -> str:
    return _now


def say(en: str, ko: str) -> str:
    """The same sentence in both languages, next to each other so that neither is forgotten when the other changes."""
    return particles(ko) if _now == "ko" else en


def table(lang: str) -> dict:
    """The rules, and what starts a file, in another language than the code is written in."""
    if lang not in _tables:
        _tables[lang] = {} if lang == "en" else json.loads((DATA / f"{lang}.json").read_text(encoding="utf-8"))
    return _tables[lang]


def of_rule(ident: str, lang: str = "en") -> tuple[str, str, str]:
    """(title, why, what to do) of a rule. A scan in another process, or a verdict kept from one, names rules that nothing here has loaded."""
    from .model import RULES, every_rule

    there = table(lang).get("rules", {}).get(ident) or {}
    meta = RULES.get(ident) or (None if there else every_rule().get(ident))
    if meta is None:
        return there.get("title", ident), there.get("why", ""), there.get("fix", "")
    return there.get("title", meta.title), there.get("why", meta.why), there.get("fix", meta.fix)


def of_trigger(text: str, lang: str = "en") -> str:
    """When something runs on its own ("npm install / pnpm install / yarn in this folder")."""
    there = table(lang)
    if known := there.get("triggers", {}).get(text):
        return known
    for pattern, said in there.get("patterns", ()):  # with the name of an agent or a file in it
        if m := re.fullmatch(pattern, text):
            return m.expand(said)
    return text


def of_message(text: str, lang: str = "en") -> str:
    """What was found at one place. Names, paths and addresses in it stay as they are, and so does a sentence the table does not have."""
    if lang == "en" or not text:
        return text
    look = _Lookup(lang)
    there = look.sentence(text)[0] or look.several(text)[0]
    return (particles(there) if lang == "ko" else there) or text


_BOTH = re.compile(r"(.)([\"'”’`)\]>/*]{0,20})(을\(를\)|이\(가\)|은\(는\)|과\(와\)|\(으\)로)", re.S)


def particles(text: str) -> str:
    """을 or 를, by the sound the word before it ends in. Where Latin letters leave it open, both stay, as Korean programs write it."""
    if "(" not in text:
        return text

    def one(m) -> str:
        last, both = m.group(1), m.group(3)
        if ")" in m.group(2):  # a remark in brackets leaves the sound to the word before it
            before = text[max(0, m.start() - 300):m.start()].rpartition("(")[0].rstrip("\"'”’`*")
            last = before[-1:].strip() or last
        if "가" <= last <= "힣":
            tail = (ord(last) - 0xAC00) % 28
        elif last.isdigit():
            tail = {"0": 1, "1": 8, "3": 1, "6": 1, "7": 8, "8": 8}.get(last, 0)
        elif last.lower() in "lmn":
            tail = 8 if last.lower() == "l" else 1
        elif last.lower() in "adhiorsuvwxy":
            tail = 0
        else:
            return m.group()
        if both == "(으)로":
            said = "으로" if tail not in (0, 8) else "로"
        else:
            said = both[0] if tail else both[2]
        return m.group(1) + m.group(2) + said

    return _BOTH.sub(one, text)


_sorted: dict[str, list] = {}
_by_ends: dict[tuple[str, str, str], list] = {}


def _sentences(lang: str) -> list[tuple[list[str], list[str], str, int, bool]]:
    """The sentences with something filled in: (the words around the gaps, the gaps, the translation, how many letters the words have,
    whether something in a gap is looked up as well). Of two readings that know the same number of letters the first is taken: a note
    behind a sentence comes off first, and "name: sentence" last."""
    if lang not in _sorted:
        rows = [(re.split(r"\{\**\}", en), re.findall(r"\{\**\}", en), there) for en, there in table(lang).get("messages", {}).items() if "{" in en]
        whole = [(words, gaps, there, sum(map(len, words)), "{*}" in gaps or "/}" in there) for words, gaps, there in rows]
        _sorted[lang] = sorted(whole, key=lambda r: (r[3] < 5, "{*}" not in r[1], -r[3]))
    return _sorted[lang]


def _likely(lang: str, text: str) -> list[tuple[list[str], list[str], str, int, bool]]:
    """Those of the sentences, in the same order, that begin and end with the same letter as the text or with a gap."""
    ends = (lang, text[:1], text[-1:])
    if ends not in _by_ends:
        _by_ends[ends] = [row for row in _sentences(lang) if row[0][0][:1] in ("", ends[1]) and row[0][-1][-1:] in ("", ends[2])]
    return _by_ends[ends]


MOST = 80  # pieces of one sentence that are looked up


class _Lookup:
    """One sentence, looked up. `{}` in the table is a name, `{*}` a sentence of its own, and `{1/}` in the translation a word that the table
    may have as well; either may be a list with commas. Of all the ways to read a sentence the one counts in which the table knows the most
    letters: "{} script {}" would read "package.json script fmt line 1: deletes the home folder" as two names. A name may have been chosen to
    look like many sentences at once, so no piece is looked up twice, and only so many of them at all."""

    def __init__(self, lang: str):
        self.lang, self.known = lang, table(lang).get("messages", {})
        self.tried: dict[str, tuple[str, int]] = {}

    def sentence(self, text: str) -> tuple[str, int]:
        """The translation and how many letters of the text the table knows, or ("", 0)."""
        if text in self.known:
            return self.known[text], len(text)
        if text in self.tried or len(self.tried) >= MOST:
            return self.tried.get(text, ("", 0))
        self.tried[text] = best = ("", 0)
        for words, gaps, there, letters, deep in _likely(self.lang, text):
            if text.startswith(words[0]) and text.endswith(words[-1]) and (deep or letters > best[1]):
                read = self._read(text, words, gaps, there)
                if read[1] > best[1]:
                    best = read
        self.tried[text] = best
        return best

    def several(self, text: str, names: bool = False) -> tuple[str, int]:
        """Several words or sentences with commas between them, when the table has every one. Among `names` one word may be left as it is."""
        some = [(piece, *self.sentence(piece)) for piece in text.split(", ")] if ", " in text else []
        if any(not said and not (names and " " not in piece) for piece, said, _ in some) or not any(n for *_, n in some):
            return "", 0
        return ", ".join(said or piece for piece, said, _ in some), sum(n for *_, n in some)

    def _read(self, text: str, words: list[str], gaps: list[str], there: str) -> tuple[str, int]:
        """The text as this sentence of the table. A sentence in a gap may hold the very sign that stands behind the gap, "(" for one, so it
        is measured from both ends. Where nobody has translated it the whole stays in one language."""
        best = ("", 0)
        for from_the_end in (False, True) if "{*}" in gaps else (False,):
            if (found := _gaps(text, words, from_the_end)) is None:
                return best
            inner, names, knows = {}, [], sum(map(len, words))
            for gap, piece in zip(gaps, found, strict=True):
                if gap == "{}":
                    names.append(piece)
                    continue
                said, n = self.sentence(piece)
                inner[gap], more = (said, n) if said else self.several(piece)
                knows += more
            if not all(inner.values()):
                continue
            for n in {int(n) for n in re.findall(r"\{(\d)/\}", there)}:
                # several words before one: a name in "sending data to {}" takes in every word that follows it
                said, more = self.several(names[n - 1], names=True)
                if not said:
                    said, more = self.sentence(names[n - 1])
                names[n - 1], knows = said or names[n - 1], knows + more
            if knows > best[1]:
                best = re.sub(r"\{(\d)/?\}|\{\*+\}", lambda m, a=names, b=inner: a[int(m.group(1)) - 1] if m.group(1) else b[m.group()], there), knows
        return best


def _gaps(text: str, words: list[str], from_the_end: bool = False) -> list[str] | None:
    """What stands between the words, when they stand in the text in this order and nothing is left over. The text begins and ends with
    the first and the last of them."""
    at, end, found = len(words[0]), len(text) - len(words[-1]), []
    if from_the_end:
        for piece in reversed(words[1:-1]):
            to = text.rfind(piece, at, end)
            if to < 0 or to + len(piece) >= end:
                return None
            found.append(text[to + len(piece):end])
            end = to
        return [text[at:end], *reversed(found)] if at < end else None
    for piece in words[1:-1]:
        to = text.find(piece, at, end)
        if to <= at:
            return None
        found.append(text[at:to])
        at = to + len(piece)
    return [*found, text[at:end]] if at < end else None
