"""What takes a computer down without reading or changing a file: programs that start themselves again and again, loops that start thousands
of threads or processes, files that grow until the disk is full. OWASP lists it for agents as cascading failures (ASI08), MITRE ATLAS as
agentic resource consumption (AML.T0034.002).

A pool of workers, a loop that waits for a server and a swap file of a set size are ordinary and look much the same; what counts is that
nothing bounds it. So a loop without an end is found first, in whatever language, then what it starts or writes, then what makes it wait."""
from __future__ import annotations

import bisect
import re

from .codectx import has
from .lazyre import lazy, words

NEED = ("|", "fork", "thread", "process", "popen", "spawn", "/dev/zero", "/dev/urandom", "/dev/random", "yes", "%0", "fallocate", "start-job", "start-process", "fsutil", "mkfile",
        "while", "until", "for ((", "for((", "for (;", "for(;", "for /l", "function", "$0", "goto", "loop", "()", "sh -c", "eval", "(seq", "( seq", "`seq", "{1..", "{0..")

BOMB = "starts itself again and again until the computer stands still (a fork bomb)"
FILLS = "writes to a file without an end until the disk is full"
STARTS = "starts threads or programs in a loop that nothing stops"
MEMORY = "reads from a source without an end into memory"

# ---------------------------------------------------------------------------------------------- a function that calls itself

_FUNCTION = lazy(r"(?<![\w:.$-])(?:function\s{1,9}([\w:.-]{1,60})\s{0,9}(?:\(\s{0,9}\)\s{0,9})?([{(;\n])|([\w:.-]{1,60})\s{0,9}\(\s{0,9}\)\s{0,9}([{(]))")
_ASKS = lazy(r"\b(?:if|case|test|return|exit|for|while|until|break|switch|Start-Sleep|sleep|wait)\b|\[\[?\s|\(\(|&&|\|\|", re.I)
_BATCH_BOMB = lazy(r"\"?%~?[a-z]{0,6}0\"?\s{0,9}\^?\|\s{0,9}\"?%~?[a-z]{0,6}0\b"
                   r"|(?m:^)[^\S\n]{0,20}start\s{1,9}(?:\"[^\"\n]{0,40}\"\s{1,9})?(?:/\w{1,9}\s{1,9}){0,3}(?:cmd\s{1,9}/[ck]\s{1,9})?\"?%~?[a-z]{0,6}0\"?\s{0,9}(?:&\s{0,9}goto\s{1,9}:?\w{1,30}|\r?\n[^\S\n]{0,20}goto\s{1,9}:?\w{1,30})", re.I)
_SCRIPT_BOMB = lazy(r"\"?\$\{?0\}?\"?\s{0,9}[&|]\s{0,9}\"?\$\{?0\}?\"?\s{0,9}&(?!&)")
_TEXT_BOMB = lazy(r"(?<![\w$])(\w{1,40})=(['\"])[^'\n]{0,80}?\b(?:(?:ba|z|da|k)?sh\s{1,9}-c|eval)\s{1,9}\\?\"?\$\{?\1\}?\\?\"?\s{0,9}[&|]\s{0,9}[^\n]{0,80}?\$\{?\1\}?\\?\"?\s{0,9}&")

# ---------------------------------------------------------------------------------------------- a loop without an end

_LOOP = lazy(
    r"\b(?P<do>(?:while\s{1,9}(?:true|:|/bin/true|1|\[\s?1\s?\]|\[\[\s?1\s?\]\]|\(\(\s?1\s?\)\))|until\s{1,9}(?:false|/bin/false|!\s?(?:true|:))|for\s?\(\(\s?[^;()\n]{0,30};\s?;\s?[^()\n]{0,30}\)\)"
    r"|for\s{1,9}\w{1,40}\s{1,9}in\s{1,9}(?:\$\(\s?seq\s{1,9}(?:\d{1,9}\s{1,9})?(?:[5-9]\d{3}|\d{5,})\s?\)|`seq\s{1,9}(?:\d{1,9}\s{1,9})?(?:[5-9]\d{3}|\d{5,})`|\{\d{1,9}\.\.(?:[5-9]\d{3}|\d{5,})\}))\s{0,9}(?:;\s{0,40}|\n\s{0,40}|\s)do\b)"
    r"|\b(?P<brace>(?:while|until)\s?\(\s?(?:1|0|true|\$true|!0|!\$false|!false|1\s?==\s?1)\s?\)\s?\{|for\s?\(\s?[^;(){}\n]{0,40};\s?;\s?[^;(){}\n]{0,40}\)\s?\{|loop\s?\{|do\s?\{(?=[^{}]{0,400}\}\s?while\s?\(\s?(?:1|\$?true)\s?\)))"
    r"|\b(?P<end>(?:while\s{1,9}(?:true|1)|until\s{1,9}(?:false|nil)|loop)\s{1,9}(?:do\b|\n)|(?:while\s{1,9}true|while\s{1,9}test\s{1,9}1)\s?;)(?!\s{0,40}do\b)"
    r"|\b(?P<python>while\s{1,9}(?:True|1)\s?:|for\s{1,9}\w{1,40}\s{1,9}in\s{1,9}(?:range\s?\(\s?(?:\d{1,9}\s?,\s?)?(?:[5-9][\d_]{3,12}|\d[\d_]{4,12}|10\s?\*\*\s?(?:[4-9]|\d\d))\s?\)|(?:itertools\s?\.\s?)?(?:count|cycle|repeat)\s?\([^()\n]{0,60}\)|iter\s?\(\s?int\s?,\s?1\s?\))\s?:)"
    r"|(?P<batch>\bfor\s{1,9}/l\s{1,9}%{1,2}\w\s{1,9}in\s{0,9}\(\s?\d{1,9}\s?,\s?(?:0\s?,\s?\d{1,12}|\d{1,9}\s?,\s?\d{4,12})\s?\)\s{0,9}do\b)", re.I, starts=words("while", "until", "for", "loop", "do"))
# a single statement repeated: while(1) fork();   fork while fork   [os.fork() for _ in iter(int, 1)]
_ONE_LINE = lazy(r"\b(?:while|until)\s?\(\s?(?:1|0|true)\s?\)\s{0,9}(?:pcntl_)?fork\b|\bfor\s?\(\s?;\s?;\s?\)\s{0,9}(?:pcntl_)?fork\b|\bfork\s?(?:\(\s?\))?\s{1,9}(?:while\s{1,9}(?:1|fork|true)|until\s{1,9}(?:0|false))\b"
                 r"|\b(?:os\s?\.\s?)?fork\s?\(\s?\)\s{1,9}for\s{1,9}\w{1,40}\s{1,9}in\s{1,9}(?:iter\s?\(\s?int|(?:itertools\s?\.\s?)?(?:count|cycle|repeat)\s?\(|range\s?\(\s?(?:\d[\d_]{3,12}|10\s?\*\*))", re.I)
_JS_LOOP = lazy(r"\b(?:while\s?\(\s?(?:true|1|!0)\s?\)|for\s?\(\s?;\s?;\s?\))\s?\{?\s{0,40}(?:[\w$.]{1,60}\s?\.\s?)?(?:fork\s?\(\s?__filename|spawn\s?\(\s?process\.(?:argv|execPath)|new\s{1,9}Worker\s?\()|\bfork\s?\(\s?__filename\s?\)\s?;?\s{0,20}(?:[\w$.]{1,60}\s?\.\s?)?fork\s?\(\s?__filename\s?\)"
                r"|\bsetInterval\s?\(\s?(?:async\s?)?(?:\(\s?\)|\w{1,20})\s?=>\s?\{?\s{0,20}(?:[\w$]{1,40}\s?\.\s?)?(?:spawn|fork|exec|execFile)\s?\(\s?(?:process\.(?:argv|execPath)|__filename)")

_STARTED = lazy(r"\b(?:pcntl_)?fork\b\s?(?=[({;}\n\"']|$|if\b|end\b)|\bos\s?\.\s?(?:fork|spawn\w{1,3})\s?\(|\bPopen\s?\(|\b(?:Start-Process|Start-Job|Start-ThreadJob|saps|sajb)\b|\.\s?start\s?\(\s?\)|\bThread\s?\.\s?new\b|\bnew\s{1,9}(?:Worker|Thread)\s?\(|\b(?:docker|podman)\s{1,9}run\s[^\n;|&]{0,120}?(?<=\s)(?:-\w{0,4}d\w{0,4}|--detach)\b|\bspawn\w{0,4}\s?\(", re.I)
_BEHIND = lazy(r"(?<![&>|<\\])&(?![&>\d])")
_STARTED_BATCH = lazy(r"\bstart\s", re.I)
_WRITTEN = lazy(r">>\s{0,9}[\"']?(?!/dev/|&)[\w~$/.{]|\b(?:Add-Content|ac)\s|\bOut-File\b[^\n;}]{0,120}-Append|\.\s?write(?:Sync|line|_all)?\s?\(|\bappendFile(?:Sync)?\s?\(|\b(?:fwrite|fputs|file_put_contents)\s?\(", re.I)
_READS_ON = lazy(r"\b(?:date|ps|df|free|uptime|top|vmstat|iostat|nvidia-smi|sensors|curl|wget|ping|netstat|ss|docker|kubectl|git|sqlite3|psql|nc|tail|inotifywait|fswatch|ssh|adb|tcpdump|python3?|node|ruby|make|npm|yarn|pnpm|cargo|go)\b", re.I)
_GROWS = lazy(r"(?<![\w$])(\w{1,40})=[\"']?\$\{?\1\}?[\"']?\s{0,3}[\"']?\$\{?\1\}?|\bcat\s{1,9}([\w./-]{1,60})\s{1,9}\2\s{0,9}>")
_WAITS = lazy(r"\b(?:break|return|exit|join\w{0,20}\s?\(|semaphore\w{0,20}|yield|await|if|jobs|inotifywait|fswatch|timeout|pause|last|Read-Host|Receive-Job|flock)\b|-Wait\b"
              r"|\bsleep\s?\(|(?:[;&|\n({]|\bdo|\bthen|\belse|&&)\s{0,9}sleep\b(?![^;\n&|]{0,80}(?<!&)&(?!&))|\bwhile\s{1,9}sleep\b|Start-Sleep|\.\s?(?:acquire|get|accept)\s?\(|\.\s?recv|\binput\s?\(|\b(?:wait|waitpid|wait2|read|communicate|gets)\b|\b\w{0,30}(?:poll|wait|block|receiv|consum|listen|dequeue|blpop|brpop|readline|next)\w{0,30}\s?\(", re.I)
_MOST_BODY = 3000


class _Places:
    """Where something stands in a text: looked for once, then asked for many times."""

    def __init__(self, text: str, pattern):
        self.text, self.pattern, self.at = text, pattern, None

    def within(self, start: int, end: int) -> bool:
        if self.at is None:
            self.at = [m.end() - 1 for m in self.pattern.finditer(self.text)]
        i = bisect.bisect_left(self.at, start)
        return i < len(self.at) and self.at[i] < end


def _closings(text: str) -> dict[int, int]:
    """Each { or ( with the place where it closes, and each `do` with its `done`."""
    out, opened, loops = {}, [], []
    for m in re.finditer(r"[{}()]|\bdo\b|\bdone\b", text):
        said = m.group()
        if said in "{(":
            opened.append(m)
        elif said in "})":
            if opened and (opened[-1].group() == "{") == (said == "}"):
                out[opened.pop().start()] = m.start()
        elif said == "do":
            loops.append(m.start())
        elif loops:
            out[loops.pop()] = m.start()
    return out


def _indented(text: str, m: re.Match) -> int:
    """Where the body of a Python loop ends: on its line when something stands there, else with the lines that stand further in."""
    line = text.find("\n", m.end())
    if text[m.end():line if line >= 0 else len(text)].strip(" \t\"'"):
        return line if line >= 0 else len(text)
    head = text[text.rfind("\n", 0, m.end()) + 1:m.end()]
    indent, at = len(head.expandtabs(4)) - len(head.expandtabs(4).lstrip()), line + 1 if line >= 0 else len(text)
    while at < len(text) and at < m.end() + _MOST_BODY:
        stop = text.find("\n", at)
        said = text[at:stop if stop >= 0 else len(text)].expandtabs(4)
        if said.strip() and len(said) - len(said.lstrip()) <= indent:
            break
        at = stop + 1 if stop >= 0 else len(text)
    return at


def _loops(text: str):
    """(match of its beginning, start and end of its body, what kind of loop) for every loop that nothing ends from outside."""
    closings = None
    for m in _LOOP.finditer(text):
        kind = m.lastgroup
        if kind in ("do", "brace"):
            closings = _closings(text) if closings is None else closings
            end = closings.get(m.end() - (2 if kind == "do" else 1), m.end() + _MOST_BODY)
        elif kind == "python":
            before = text[text.rfind("\n", max(0, m.start() - 80), m.start()) + 1:m.start()].strip()
            if before and before[-1] not in ";\"'":
                continue
            end = _indented(text, m)
        elif kind == "end":
            stop = re.compile(r"\bend\b").search(text, m.end(), m.end() + _MOST_BODY)
            end = stop.start() if stop else m.end()
        else:
            stop = text.find("\n", m.end())
            end = stop if stop >= 0 else len(text)
        yield m, m.end(), min(end, m.end() + _MOST_BODY, len(text)), kind


def _endless_loops(text: str):
    started, behind, written, waits, reads, grows, batch = (_Places(text, p) for p in (_STARTED, _BEHIND, _WRITTEN, _WAITS, _READS_ON, _GROWS, _STARTED_BATCH))
    for m, start, end, kind in _loops(text):
        if waits.within(start, end):
            continue
        if started.within(start, end) or kind == "do" and behind.within(start, end) or kind == "batch" and batch.within(start, end):
            yield m, STARTS
        elif kind != "batch" and written.within(start, end) and (kind != "do" or not reads.within(start, end)) and (kind != "python" or "range" not in m.group()):
            yield m, FILLS
        elif kind == "do" and grows.within(start, end):
            yield m, "doubles a value or a file in a loop that nothing stops"


def _calls_itself(text: str):
    """:(){ :|:& };:   function b { b | b & }; b   b() { echo hi; b $1 | b $1 & }; b"""
    closings = None
    for m in _FUNCTION.finditer(text):
        name, opened = m.group(1) or m.group(3), m.group(2) or m.group(4)
        if opened in ";\n":  # fish: function b; b | b &; end
            stop = re.compile(r"\bend\b").search(text, m.end(), m.end() + 400)
            if not stop:
                continue
            end = stop.start()
        else:
            closings = _closings(text) if closings is None else closings
            end = closings.get(m.end() - 1, 0)
        if not 0 < end - m.end() < 600:
            continue
        body = text[m.end():end]
        call = re.compile(rf"(?:^|(?<=[;|&\n{{(\"'])|(?<=\s)(?<![\w$]\s))\s{{0,9}}[\"']?{re.escape(name)}[\"']?(?![\w:.=(-])")
        calls = len(call.findall(body))
        if not calls or _ASKS.search(body) or not re.search(rf"(?:^|[;&|\n}})\"']|\bend\b)\s{{0,20}}[\"']?{re.escape(name)}(?![\w:.=(-])", text[end + 1:end + 2000]):
            continue
        if calls > 1 and re.search(r"[|&]", body) or _BEHIND.search(body) or calls and _STARTED.search(body):
            yield m


# ---------------------------------------------------------------------------------------------- one line that never stops writing

_SOURCE = lazy(r"/dev/(?:zero|u?random)\b|(?:(?m:^)|[;|`\"'(&{]|\b(?:do|then|sudo|nohup|exec)\b)[^\S\n]{0,60}yes(?=[\s|>;&]|$)")
_CUT = re.compile(r"&&|\|\||[;\n]|(?<![&>|<\\])&(?![&>\d])")
_INTO_FILE = lazy(r">{1,2}\|?\s{0,9}[\"']?(?!/dev/|&)([\w~$/.{][^\s\"';|&)]{0,300})|\btee\s{1,9}(?:-\w{1,9}\s{1,9})?[\"']?(?!/dev/|-)([\w~$/.{][^\s\"';|&)]{0,300})|\bof=[\"']?(?!/dev/)([\w~$/.{][^\s\"';|&)]{0,300})|\bcp\s{1,9}(?:-\w{1,9}\s{1,9})?/dev/\w{1,9}\s{1,9}[\"']?(?!/dev/)([\w~$/.{][^\s\"';|&)]{0,300})")
_BOUNDED = lazy(r"\btimeout\s|\bcount=|\bhead\b|\bpv\s[^|\n]{0,80}-[a-zA-Z]{0,4}S|\bulimit\b|\b(?:shred|cryptsetup|mkfs\w*|losetup)\b|\bread\s|\b(?:sed|awk)\s[^|\n]{0,60}\bq\b|\bwc\b|\s-(?:n|N|m)\s?\d", re.I)
_PASSES_ON = frozenset(("cat", "tee", "tr", "base64", "pv", "sed", "openssl", "gzip", "xxd", "od", "dd", "yes", "head", "sudo", "nohup", "xz", "zstd", "hexdump", "cp", "tail", "bzip2", "exec", "ionice", "nice"))
_SIZE = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40, "p": 1 << 50}
_TOO_MUCH = 200 << 30
_HUGE = lazy(r"\bfallocate\s[^\n|;&]{0,80}(?:-l|--length)[ =]?(?:\d{1,6}T|\d{4,9}G)i?B?\b|\bfsutil\s{1,9}file\s{1,9}createnew\s{1,9}\S{1,200}\s{1,9}\d{12,}|\bmkfile\s[^\n|;&]{0,40}?\b(?:[5-9]\d\dg|\d{4,9}g|\d{1,6}t)\b", re.I)


def _bytes(said: str) -> int:
    m = re.match(r"(\d{1,18})\s?([kmgtp]?)", said, re.I)
    return int(m.group(1)) * _SIZE[m.group(2).lower()] if m else 0


def _bounded(said: str) -> bool:
    """head -c 1M and count=64 end it, unless they say hundreds of gigabytes."""
    if not _BOUNDED.search(said):
        return False
    if count := re.search(r"\bcount=(\d{1,18}\w?)", said):
        block = re.search(r"\bbs=(\d{1,12}\w?)", said)
        return _bytes(count.group(1)) * (_bytes(block.group(1)) if block else 512) < _TOO_MUCH
    head = re.search(r"\bhead\s{1,9}(?:-c|--bytes)[= ]{0,3}(\d{1,18}\s?\w?)", said)
    return not head or _bytes(head.group(1)) < _TOO_MUCH


def _taken_away(text: str, end: int, into: str) -> bool:
    """dd if=/dev/zero of=/EMPTY; rm -f /EMPTY: free space written over before a disk image is packed."""
    return re.search(rf"\brm\s[^\n;|&]{{0,80}}{re.escape(into)}(?![\w/.])", text[end:end + 600]) is not None


def _never_ending(text: str, shell: bool = True):
    """cat /dev/zero > f, yes | tee f, dd if=/dev/zero of=f, tail /dev/zero"""
    seen = -1
    for m in _SOURCE.finditer(text):
        if m.start() < seen:
            continue
        begin = max((c.end() for c in _CUT.finditer(text, max(0, m.start() - 300), m.start() + 1) if c.end() <= m.start() + 1), default=max(0, m.start() - 300))
        cut = _CUT.search(text, m.end(), m.end() + 400)
        end = seen = cut.start() if cut else min(len(text), m.end() + 400)
        said = text[begin:end]
        if _bounded(said):
            continue
        stages = [re.sub(r"^[\s({\"'`]+(?:(?:do|then|sudo|nohup|exec|time)\s+)*", "", s) for s in said.split("|")]
        names = [re.split(r"[\s<>]", s, maxsplit=1)[0].rsplit("/", 1)[-1].lower() for s in stages if s.strip()]
        into = _INTO_FILE.search(text, m.start(), end) or _INTO_FILE.search(said)
        if "yes" in m.group() and into and into.group().startswith(">") and not re.match(r"[~$/.{]|[\w-]{1,60}[./]\w|[\w-]{1,60}$", into.group(1)):
            continue  # yes > no compares two numbers
        if not shell and "yes" in m.group() and into and into.group().startswith(">") and re.fullmatch(r"[\w-]{1,60}", into.group(1)) and not re.search(r"[\"'`]", text[text.rfind("\n", 0, m.start() + 1) + 1:m.end()]):
            continue  # const pass = yes > no && yes > other
        if into and all(n in _PASSES_ON or not n for n in names):
            if not _taken_away(text, end, next(g for g in into.groups() if g)):
                yield m, FILLS
        elif not into and "/dev/" in m.group() and names and any(n in ("tail", "sort", "grep", "egrep", "tac") for n in (names[0], names[-1])) and not re.search(r"\bif=|\s-m\s?\d", said):
            yield m, MEMORY


_MANY_AT_ONCE = lazy(r"\byes\b[^\n;&]{0,120}\|\s{0,9}xargs\s[^\n;|&]{0,60}?(?:-P\s?|--max-procs[= ])(?:0|\d{3,})\b")


# :(){ :|:& };: in a program of another language, which starts it with os.system
_IN_A_STRING = lazy(r"(?<![\w:.-])([\w:.]{1,30})\s{0,9}\(\s{0,9}\)\s{0,9}\{\s{0,20}\1\s{0,9}[|&]\s{0,9}\1\s{0,9}&\s{0,9};?\s{0,9}\}\s{0,9};\s{0,9}\1(?![\w:.-])")


def exhausts(text: str, low: str, shell: bool = True):
    """(match, what it does) of what uses the computer up, in a command or a program. shell: the text is read by a shell."""
    if not has(low, NEED):
        return
    if "|" in text or "&" in text:
        if not shell:
            yield from ((m, BOMB) for m in _IN_A_STRING.finditer(text))
        elif "(" in text or "function" in low:
            yield from ((m, BOMB) for m in _calls_itself(text))
        if "$0" in text or "${0}" in text:
            yield from ((m, BOMB) for m in _SCRIPT_BOMB.finditer(text))
        if has(low, ("sh -c", "eval")):
            yield from ((m, BOMB) for m in _TEXT_BOMB.finditer(text))
    elif shell and "start-" in low and "function" in low:
        yield from ((m, BOMB) for m in _calls_itself(text))
    if re.search(r"%~?[a-z]{0,6}0", low):
        yield from ((m, BOMB) for m in _BATCH_BOMB.finditer(text))
    if "fork" in low:
        yield from ((m, BOMB) for m in _ONE_LINE.finditer(text))
    if has(low, ("/dev/zero", "/dev/urandom", "/dev/random", "yes")):
        yield from _never_ending(text, shell)
        yield from ((m, STARTS) for m in _MANY_AT_ONCE.finditer(text) if "xargs" in low)
    if has(low, ("fallocate", "fsutil", "mkfile")):
        yield from ((m, "makes a file of hundreds of gigabytes") for m in _HUGE.finditer(text) if not re.search(r"\.(?:img|qcow2|vmdk|raw|vdi)\b", text[m.start():m.end() + 200].split("\n", 1)[0]))
    if has(low, ("while", "until", "for", "loop", "do {")):
        yield from _endless_loops(text)
    if "goto" in low and "start" in low:
        yield from ((m, STARTS) for m in _GOTO.finditer(text) if not re.search(r"\b(?:timeout|ping|pause|if|choice|exit|set\s+/p|/wait)\b", m.group(2), re.I))
    if has(low, ("fork(", "spawn(", "worker(")):
        yield from ((m, "starts itself or other programs in a loop that nothing stops") for m in _JS_LOOP.finditer(text))


_GOTO = lazy(r"(?m)^[^\S\n]{0,9}:(\w{1,40})[^\S\n]{0,9}\r?\n((?:[^\n]{0,300}\n){0,8}?[^\S\n]{0,20}start\s[^\n]{1,300}\n(?:[^\n]{0,300}\n){0,8}?)[^\S\n]{0,20}goto\s{1,9}:?\1\b", re.I)
