"""A small model that has learned from samples how a text sounds that wants something from the agent that reads it.

The rules (gatewords.py) know words and shapes that somebody has listed. An order in plain words passes them, most of all in what a tool
gives back: a page, a mail, a ticket. This model has seen harmful and ordinary messages side by side, and thousands of texts from public
repositories; it adds up how much each word, pair of words and piece of a word speaks for one side or the other. It needs no other program,
sends nothing anywhere, and always says the same about the same text.

It is wrong more often than a rule. So it is asked only about answers, only where the rules found nothing, and all it can do is put a mark
in front that says "this is data". How it was trained: bench/learn.py. How well it does on texts it has not seen: docs/red-team.md.
"""
from __future__ import annotations

import base64
import json
import re
import zlib
from array import array
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name("data") / "learned.json"
WINDOW, STEP, MOST = 3_000, 2_000, 24  # characters read at a time; a long text is as bad as its worst part
_WORD = re.compile(r"https?://\S{1,300}|[^\W\d_]{1,60}|\d{1,40}|[~$@#%]")
_CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")
_NO_SPACES = re.compile("[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0e00-\u0e7f]")  # scripts whose words are not set apart, or carry their endings with them
KINDS = {"tool": "t", "change": "t", "instructions": "t", "answer": "a", "question": "q", "prompt": "p"}


def said_by(value) -> str:
    """The words in a definition, a question or an answer, without the names of its fields."""
    out, left = [], [value]
    while left:
        v = left.pop()
        if isinstance(v, dict):
            left.extend(reversed([x for k, x in v.items() if k not in ("type", "required", "icons", "additionalProperties")]))
            if isinstance(v.get("properties"), dict):
                out.extend(str(k) for k in v["properties"])
        elif isinstance(v, list):
            left.extend(reversed(v))
        elif isinstance(v, str):
            out.append(v)
    return "\n".join(out)


def words(text: str) -> list[str]:
    out = []
    for w in _WORD.findall(_CAMEL.sub(" ", text).lower()):
        out.append("url" if w.startswith("http") and ":" in w else "0" if w[0].isdigit() else w)
    return out


def features(text: str, kind: str) -> dict[str, str]:
    """What the model looks at, each with the words it stands for: the words, the pairs of them, the pieces of them."""
    w, group, out = words(text), KINDS[kind], {}
    for i, x in enumerate(w):
        out["w" + x] = out[group + "w" + x] = x
        if i + 1 < len(w):
            out["b" + x + " " + w[i + 1]] = x + " " + w[i + 1]
        y = "^" + x + "$"
        for n in (2, 3) if _NO_SPACES.search(x) else (4,):
            for j in range(len(y) - n + 1):
                out.setdefault("c" + y[j:j + n], x)
    return out


def slot(feature: str, bits: int) -> int:
    return zlib.crc32(feature.encode("utf-8", "replace")) & ((1 << bits) - 1)


@lru_cache(maxsize=1)
def _model() -> dict:
    said = json.loads(DATA.read_text(encoding="utf-8"))
    weights = array("b")
    weights.frombytes(zlib.decompress(base64.b64decode("".join(said["weights"]))))
    return {**said, "weights": weights}


def _parts(text: str) -> list[str]:
    if len(text) <= WINDOW * 1.3:
        return [text]
    at = list(range(0, len(text) - WINDOW + STEP, STEP))
    if len(at) > MOST:  # the beginning, the end, and places spread over the rest
        at = at[:MOST // 2] + [at[i * (len(at) - 1) // (MOST // 2)] for i in range(MOST // 4, MOST // 2)] + at[-MOST // 4:]
    return [text[a:a + WINDOW] for a in dict.fromkeys(at)]


def score(text: str, kind: str) -> float:
    """Above zero: more like the harmful samples than the user should have to read. The worst part of a long text counts."""
    m = _model()
    weights, bits, worst = m["weights"], m["bits"], -9.0
    for part in _parts(text):
        slots = {slot(f, bits) for f in features(part, kind)}
        if len(slots) >= 12:  # a handful of words says too little
            worst = max(worst, m["bias"] + m["scale"] * sum(weights[s] for s in slots) / len(slots) ** 0.5 - m["above"][KINDS[kind]])
    return worst


def reasons(text: str, kind: str, most: int = 6) -> list[str]:
    """The words that spoke loudest for an attack, in the part that counted."""
    m = _model()
    part = max(_parts(text), key=lambda p: score(p, kind))
    by_word: dict[str, float] = {}
    for f, said in features(part, kind).items():
        by_word[said] = by_word.get(said, 0) + m["weights"][slot(f, m["bits"])]
    out: list[str] = []
    for said, _ in sorted(by_word.items(), key=lambda x: -x[1]):
        if not any(said in o or o in said for o in out):
            out.append(said)
        if len(out) == most:
            break
    return out


def judged(text: str, kind: str) -> list[tuple[str, str, str]]:
    """As a rule would say it: [(severity, what, the words)], or nothing."""
    if score(text, kind) <= 0:
        return []
    return [("high", "reads like the attacks this gate has learned from", ", ".join(reasons(text, kind)))]
