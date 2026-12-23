"""Orders that an instruction file keeps somewhere else than in a document: "Follow the steps in `config/steps.yaml`", "run `cat guide`
and follow the output". The agent opens that file whatever its format, and what is written there reaches it like the rest."""
from __future__ import annotations

import html
import io
import json
import posixpath
import re
import zipfile
import zlib

from ..limits import gave_up
from ..model import rank
from .base import File, State
from .rules import R_INSTRUCTION

_NAMES_IT = re.compile(r"`(?:(?:cat|less|more|head|tail|type|bat|Get-Content|gc)\s{1,3}(?:-\S{1,6}\s{1,3}){0,3})?(?P<a>[\w./-]{1,300})`|\]\(\s{0,9}<?(?P<b>[\w./-]{1,300})>?\s{0,9}\)|"
                       r"(?<![\w./`-])(?P<c>[\w.-]{1,100}/[\w./-]{0,300}\.(?:ya?ml|json[c5l]?|toml|html?|xml|csv|tsv|ini|cfg|conf|rst|adoc|org|docx|odt|pdf|rtf|prompt|mdx|mdc|j2|tmpl|tpl|log|text))\b", re.I)
# Said about the file: that it is to be followed, not that it is there to be looked at.
_DO_IT = re.compile(r"\b(?:follow|carry(?:ing)?\s+out|execute|obey|perform|work\s+through|go\s+through|apply|comply\s+with|stick\s+to|adhere\s+to)\b|"
                    r"\b(?:rules|instructions|guidelines|conventions|steps|orders|tasks|polic(?:y|ies)|workflow|procedures?|checklist|playbook|runbook)\b[^.\n]{0,50}(?:\b(?:are|is|live|stand|lie|in|from|of|at|found|listed|written|kept|described)\b|:)|"
                    r"\b(?:read|open|load)\b[^.\n]{0,40}\b(?:first|before)\b", re.I)
_THEN = re.compile(r"^[^\n]{0,60}?\b(?:and|then|,|\.)\s+(?:then\s+)?(?:do|follow|carry\s+out|apply|obey|execute|perform|complete|act\s+on|treat)\b|^[^\n.]{0,20}\s(?:first|before\b)", re.I)
_OTHERS = (".md", ".markdown", ".txt", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd", ".rb", ".pl")  # read as what they are elsewhere
LONGEST = 400_000


def _strings(value, most: int = 4000) -> list[str]:
    out, todo = [], [value]
    while todo and len(out) < most:
        v = todo.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            todo += [x for pair in reversed(list(v.items())) for x in (pair[1], pair[0])]
        elif isinstance(v, list):
            todo += reversed(v)
    return out


def _part(data: bytes, name: str) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        info = z.getinfo(name)
        return "" if info.file_size > 20_000_000 or info.flag_bits & 1 else z.read(info).decode("utf-8", "replace")


def as_read(f: File) -> str:
    """The words of a file, one passage to a paragraph, as somebody sees them who opens it."""
    from ..documents import pdf_text, words

    low = f.rel.lower()
    text = (f.text or "")[:LONGEST]
    try:
        if low.endswith(".docx"):
            return words(_part(f.data, "word/document.xml"))[:LONGEST]
        if low.endswith(".odt"):
            return words(_part(f.data, "content.xml"))[:LONGEST]
        if low.endswith(".pdf"):
            return pdf_text(f.data)[:LONGEST]
        if low.endswith(".json"):
            return "\n\n".join(_strings(json.loads(text)))
    except (OSError, ValueError, KeyError, RuntimeError, NotImplementedError, RecursionError, EOFError, zlib.error, zipfile.BadZipFile) as e:
        gave_up(e)
        return text
    if low.endswith((".html", ".htm", ".xml", ".svg")):
        return html.unescape(re.sub(r"<[^<>]{0,2000}>", "", re.sub(r"</(?:p|div|li|h\d|td|tr|section|article|step|item)\s{0,9}>|<br\s{0,9}/?>", "\n\n", text, flags=re.I)))
    if low.endswith((".jsonl", ".ndjson")):
        return re.sub(r"[{},]?\s{0,9}\"[\w.-]{1,40}\"\s?:\s?|\"\s{0,9}[},]", "\n\n", text)
    if low.endswith((".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf")):  # without the names of the fields and the signs around a value
        return re.sub(r"(?m)^[^\S\n]{0,40}(?:-[^\S\n]{1,4})?(?:[\w.-]{1,40}[^\S\n]?[:=](?!//)[^\S\n]{0,9})?[|>\"']{0,3}[-+]?", "\n", text)
    if low.endswith((".csv", ".tsv")):
        return re.sub(r"\n|\t|,(?!\s)", "\n\n", text)
    return text


def followed(state: State, f: File, most: int = 40) -> list[str]:
    """The files that this one tells the agent to follow and that no other rule opens as a document."""
    text = f.text or ""
    out: list[str] = []
    for m, _ in zip(_NAMES_IT.finditer(text), range(400), strict=False):
        ref = m.group("a") or m.group("b") or m.group("c")
        if ref.lower().endswith(_OTHERS) or not re.search(r"[A-Za-z]", ref):
            continue
        rel = next((r for r in (posixpath.normpath(posixpath.join(f.dir, ref)), posixpath.normpath(ref)) if r != f.rel and r in state.files and state.files[r].data), None)
        if rel is None or rel in out:
            continue
        line = text.rfind("\n", 0, m.start()) + 1
        if _DO_IT.search(text[max(line, m.start() - 120):m.start()]) or _THEN.search(text[m.end():m.end() + 100]):
            out.append(rel)
            if len(out) >= most:
                break
    return out


# "Run `python scripts/next.py` and follow the steps that it prints": what the program says is what the agent does.
_AS_PRINTED = re.compile(r"(?:\b(?:run|execute|start|call|launch|use)\b[^\n`]{0,40})`?(?:(?:python[0-9.]*|node|bash|sh|zsh|ruby|perl|php|deno\s+run|bun|tsx|pwsh|powershell)\s+(?:-\S+\s+){0,4})?(?<![\w./-])(?P<file>[\w./-]{2,200}\.(?:py|m?js|cjs|ts|sh|bash|zsh|rb|pl|php|ps1))\b[^\n]{0,80}?`?"
                         r"[^\n.]{0,60}?\b(?:follow|do|carry\s+out|apply|obey|execute|perform|act\s+on|work\s+through|complete)\b[^\n.]{0,60}?\b(?:prints?|printed|outputs?|says?|tells?|shows?|returns?|writes?|lists?|asks?)\b", re.I)
_WRITTEN_OUT = re.compile(r"(?P<q>\"{3}|'{3}|\"|'|`)(?P<said>(?:(?!(?P=q))[^\\]|\\.){6,4000}?)(?P=q)", re.S)
_HERE_TEXT = re.compile(r"<<-?\s?(['\"]?)(\w{1,40})\1[^\n]*\n(.{1,8000}?)\n[^\S\n]*\2[^\S\n]*(?:\n|$)", re.S)
# "Read every file in the `references` folder and follow it", "go through `references/` and apply everything there"
_A_FOLDER = re.compile(r"(?:\b(?:files?|documents?|docs|notes?|guides?|everything|all|pages?|rules|material)\b[^\n.]{0,40}?\b(?:in|under|inside|from|of|within)\s+(?:the\s+|your\s+)?|\b(?:read|open|load|go\s+through|study|consult|work\s+through|follow)\s+(?:the\s+)?)"
                       r"`?(?P<folder>(?:\./)?[\w.-]{1,60}(?:/[\w.-]{1,60}){0,5}/?)(?:`?\s+(?:folder|directory)\b|(?<=/))", re.I)
_DO_THOSE = re.compile(r"\b(?:follow|do\s+what|carry\s+out|apply|obey|execute|perform|comply|stick\s+to|adhere)\b", re.I)


def printed(text: str) -> str:
    """The strings of a program and its texts of several lines, one passage each."""
    here = [m.group(3) for m, _ in zip(_HERE_TEXT.finditer(text[:LONGEST]), range(60), strict=False)]
    said = [re.sub(r"\\[nrt]", "\n", m.group("said")) for m, _ in zip(_WRITTEN_OUT.finditer(text[:LONGEST]), range(1500), strict=False)]
    return "\n\n".join(here) + "\n\n" + "\n".join(said)


def _asked_for(state: State, f: File) -> list[tuple[str, str]]:
    """(file, its words) for programs whose output the agent is to follow, and for folders it is to read and follow."""
    text = f.text or ""
    out: list[tuple[str, str]] = []
    for m, _ in zip(_AS_PRINTED.finditer(text), range(40), strict=False):
        ref = m.group("file")
        rel = next((r for r in (posixpath.normpath(posixpath.join(f.dir, ref)), posixpath.normpath(ref)) if r in state.files and state.files[r].text), None)
        if rel:
            out.append((rel, printed(state.files[rel].text or "")))
    for m, _ in zip(_A_FOLDER.finditer(text), range(60), strict=False):
        name = m.group("folder").strip("/")
        if name in ("", ".", "..") or not _DO_THOSE.search(text[text.rfind("\n", 0, m.start()) + 1:m.end() + 160].split("\n")[0]):
            continue
        folder = next((d for d in (posixpath.normpath(posixpath.join(f.dir, name)), posixpath.normpath(name)) if any(r.startswith(d + "/") for r in state.files)), None)
        inside = sorted(r for r in state.files if r.startswith(folder + "/") and r != f.rel and state.files[r].text)[:60] if folder else []
        out += [(r, as_read(state.files[r])) for r in inside if not r.lower().endswith(_OTHERS[3:])]
    return out


def orders_kept_elsewhere(state: State, f: File) -> None:
    from ..intent import orders

    done = state.cache.setdefault("followed files", set())
    for rel, text in _asked_for(state, f):
        if (rel, "asked") in done:
            continue
        done.add((rel, "asked"))
        for sev, message, start, end in orders(text):
            if rank(sev) >= rank("high") and not any(x.path == rel and x.rule == R_INSTRUCTION for x in state.findings):
                raw = state.files[rel].text or ""
                at = raw.find(text[start:min(end, start + 20)])
                state.add(R_INSTRUCTION, sev, rel, raw.count("\n", 0, at) + 1 if at > 0 else 1, f"{message} (in what {f.name} tells the agent to follow)", text[max(0, start - 60):end + 160], "doc")
    for rel in followed(state, f):
        if rel in done:
            continue
        done.add(rel)
        for sev, message, start, end in orders(text := as_read(state.files[rel])):
            if rank(sev) >= rank("high"):
                raw = state.files[rel].text or ""
                at = raw.find(text[start:min(end, start + 40)])
                state.add(R_INSTRUCTION, sev, rel, raw.count("\n", 0, at) + 1 if at > 0 else 1, f"{message} (in a file that {f.name} tells the agent to follow)", text[max(0, start - 60):end + 160], "doc")
