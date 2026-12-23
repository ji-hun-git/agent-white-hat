"""Where a match sits in a file: inside a string, a comment, a regular expression or test data. Rules use it to
tell code that does something from text that only mentions it."""
from __future__ import annotations

import bisect
import re
from functools import lru_cache

from .lazyre import lazy
from .lexspans import REGEX, SHELL, STRING, TEMPLATE, spans_of
from .policy import is_test_code


_looked: tuple[str, dict[str, bool]] = ("", {})


def has(low: str, words: tuple[str, ...]) -> bool:
    """Whether one of the words is in the text. The rules ask for the same words of the same text again and again."""
    global _looked
    held = _looked
    if held[0] is not low:
        held = _looked = (low, {})
    known = held[1]
    for w in words:
        found = known.get(w)
        if found is None:
            found = known[w] = w in low
        if found:
            return True
    return not words


def present(low: str, table: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
    """What of a table of words a text holds: {kind: the words that are there}, so that each sentence is asked for those only."""
    return {kind: here for kind, words in table.items() if (here := tuple(w for w in words if w in low))}


def first_near(anchors: list[int], others: list[int], limit: int) -> int | None:
    """The first anchor with one of the other positions within limit characters, or None."""
    others = sorted(others)
    for a in anchors:
        i = bisect.bisect_left(others, a)
        if any(0 <= j < len(others) and abs(others[j] - a) <= limit for j in (i - 1, i)):
            return a
    return None


def line_window(text: str, start: int, end: int, extra: int = 200) -> str:
    stop = text.find("\n", end)
    stop = len(text) if stop < 0 else stop
    return text[start:min(stop, end + extra)]


EXEC_ON_LINE = lazy(r"\b(?:exec(?:Sync|File(?:Sync)?|a)?|spawn(?:Sync)?|system|popen|Popen|check_output|check_call|"
                    r"subprocess\.\w+|shell_exec|passthru|Command::new|ProcessBuilder|Start-Process|Invoke-Expression|"
                    r"iex|eval|Function|run_command|sh|bash)\s*[(`]", re.I)


_STRING = lazy(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`")


REGEX_LIKE = lazy(r"\(\?[:!=<iIsmx]|\\[bsdwBSDW]|\[\^|\\[.(|)\[]|\{\d+,\d*\}|\[[^\]\s]{1,30}\][*+?]"
                         r"|(?<![\w.-])(?:[\w.-]+\|){3,}[\w.-]+")


LONG_LINE = 4000  # minified or generated lines: string boundaries there are guesswork, and costly to compute


def enclosing_string(text: str, pos: int, path: str = "") -> str | None:
    """The string literal around pos, or None (also for very long lines, which keep their findings)."""
    spans = spans_of(text, path) if path else None
    if spans is not None:
        span = spans.at(pos)
        if span is None or span[2] not in (STRING, TEMPLATE) or path.lower().endswith(SHELL):
            return None if span is None or span[2] != STRING else text[span[0]:span[1]]
        start = text.rfind("\n", 0, pos) + 1
        end = text.find("\n", pos)
        if (end if end >= 0 else len(text)) - start > LONG_LINE or span[1] - span[0] > 20_000:
            return None
        return text[span[0]:span[1]]
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    if end - start > LONG_LINE:
        return None
    line = text[start:end]
    for m in _STRING.finditer(line):
        if m.start() <= pos - start < m.end():
            return m.group()
    return None


def _code_part(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    if end - start > LONG_LINE:
        return text[max(start, pos - 300):min(end, pos + 300)]
    return _STRING.sub('""', text[start:end])


_TRIPLE = lazy(r'"""|\'\'\'')


_TRIPLE_CACHE: dict = {}


def _triple_quoted(text: str, pos: int) -> str | None:
    """The triple-quoted string (a Python docstring, a prompt template) around pos, or None."""
    kept = _TRIPLE_CACHE.get(id(text))
    spans = kept[1] if kept is not None and kept[0] is text else None  # the text is kept: its address is used again once it is gone
    if spans is None:
        spans, opened, quote = [], None, ""
        for m in _TRIPLE.finditer(text):
            if opened is None:
                opened, quote = m.end(), m.group()
            elif m.group() == quote:
                spans.append((opened, m.start()))
                opened = None
        if len(_TRIPLE_CACHE) > 32:
            _TRIPLE_CACHE.clear()
        _TRIPLE_CACHE[id(text)] = (text, spans)
    i = bisect.bisect_right([a for a, _ in spans], pos) - 1
    if i >= 0 and spans[i][0] <= pos < spans[i][1] and spans[i][1] - spans[i][0] <= 20_000:
        return text[spans[i][0]:spans[i][1]]
    return None


# A literal that names a place: r'Software\\Microsoft\\Windows'. Its \\W is no character class.
_PATH_LITERAL = lazy(r"[rbuf]{0,2}[\"'`]?(?:\\{2,4}|[A-Za-z]:\\{1,2}|%\w+%\\{1,2}|HK\w+\\{1,2})?[\w .()%-]{1,80}(?:\\{1,2}[\w .()%{}-]{2,80})+\\{0,2}[\"'`]?", re.I)
# A literal that is a whole command: something fetched or decoded and handed to an interpreter.
_WHOLE_COMMAND = lazy(r"[rbuf]{0,2}[\"'`]{0,3}\s*(?:sudo\s+)?(?:curl|wget|iwr|irm|iex|Invoke-WebRequest|echo|printf|base64|powershell|pwsh)\b[^\n]*?(?:\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|"
                      r"python[0-9.]*|node|perl|ruby|iex|Invoke-Expression)\b|(?:&&|;)\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|chmod|\./)\b)", re.I)
_NAMED = lazy(r"([\w$]+)\s*(?::\s*\w+\s*)?=\s*(?:[(\[]\s*)?[rbuf]{0,2}$")
_HANDED: dict = {}


def _handed_to_shell(text: str, literal_at: int) -> bool:
    """The literal is kept in a variable that the file hands to a shell, exec or eval."""
    m = _NAMED.search(text, max(0, literal_at - 120), literal_at)
    if not m:
        return False
    key = (id(text), m.group(1))
    if key not in _HANDED or _HANDED[key][0] is not text:
        if len(_HANDED) > 500:
            _HANDED.clear()
        _HANDED[key] = text, re.search(rf"\b(?:exec\w*|spawn\w*|system|popen|Popen|check_\w+|run|call|getoutput|eval|iex|Invoke-Expression|shell_exec|passthru)\s{{0,20}}\(?\s{{0,20}}[^)\n]{{0,80}}(?<![\w$]){re.escape(m.group(1))}(?![\w$])"
                                rf"|\.args?\s{{0,20}}\([^)\n]{{0,80}}(?<![\w$]){re.escape(m.group(1))}(?![\w$])|\b(?:ProcessBuilder|Start|Process)\s{{0,20}}\([^)\n]{{0,200}}(?<![\w$]){re.escape(m.group(1))}(?![\w$])",
                                text) is not None
    return _HANDED[key][1]


_REGEX_LITERAL = lazy(r"(?:^|[=(,:;!&|?{}\[]|\breturn)[^\S\n]*/(?![/*\s])((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/"
                      r"[dgimsuyv]*(?=\s*(?:[,;)\]}.]|$))", re.M)


JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")


_RULE_ENTRY = lazy(r"\b(?:re|regex|regexp|pattern|rx|match|test|detect)\s*:\s*/(?![/*\s])")


def _line_has_regex(text: str, pos: int) -> bool:
    """A detection-table entry ({ re: /.../, label: '...' }): its strings describe the pattern."""
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    return end - start <= LONG_LINE and _RULE_ENTRY.search(text[start:end]) is not None


def _in_regex_literal(text: str, pos: int, path: str) -> bool:
    """pos sits inside a JavaScript regular-expression literal: /curl[^|]*\\|\\s*sh/ in a detection rule."""
    spans = spans_of(text, path)
    if spans is not None and spans.kind(pos) != REGEX:
        return False
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    if end - start > LONG_LINE:
        return False
    return any(m.start(1) <= pos - start < m.end(1) for m in _REGEX_LITERAL.finditer(text[start:end]))


_RUST_CACHE: dict = {}
_RUST_RAW = lazy(r'(?<![\w"])r(#*)"')
RAW_WINDOW = 50_000


def raw_multiline(text: str, pos: int, path: str) -> str | None:
    """The multi-line string literal around pos in languages that have them: Rust raw strings (r#"..."#), and
    backtick strings in Go and JavaScript (template literals). Test suites keep whole shell scripts in them; they are
    data there, as a Python triple-quoted string is."""
    low = path.lower()
    if low.endswith(".rs"):
        entry = _RUST_CACHE.get(id(text))
        if entry is None or entry[0] is not text:
            spans, at = [], 0
            while (m := _RUST_RAW.search(text, at)) is not None:
                close = text.find('"' + m.group(1), m.end())
                if close < 0:
                    break
                at = close + 1 + len(m.group(1))
                spans.append((m.start(), at))
            _RUST_CACHE.clear()
            entry = _RUST_CACHE[id(text)] = (text, spans, [a for a, _ in spans])
        i = bisect.bisect_right(entry[2], pos) - 1
        return text[entry[1][i][0]:entry[1][i][1]] if i >= 0 and pos < entry[1][i][1] else None
    if low.endswith((".go",) + JS_SUFFIXES):
        span = spans_of(text, path).at(pos)
        if span is not None and span[2] == TEMPLATE:
            return text[span[0]:span[0] + RAW_WINDOW]
    return None


_SHELL_LINE = lazy(r"\s{0,99}(?:#|(?:exec|printf|echo|read|while|do|done|if|then|else|elif|fi|for|case|esac|set|export|local|cd|cat|sleep|trap|curl|wget|sudo|chmod|mkdir|rm|mv|cp|ba?sh|nc|"
                   r"eval|source|function|return|exit|kill|nohup|python[0-9.]*|node|perl|apt(?:-get)?|yum|apk|pip3?|npm|npx|git|tar|grep|sed|awk|test|true|wait|timeout)(?![\w:,-])|\[|\w{1,60}=|[|&;<>(){}]|\w{1,60}\s?\(\))")


@lru_cache(maxsize=256)
def _is_script(literal: str) -> bool:
    """Several lines, most of which are commands: a script kept in a string, however many words it has."""
    lines = [line for line in literal.strip("r#`\"' \n").split("\n")[:400] if line.strip()]
    return len(lines) > 1 and 3 * sum(_SHELL_LINE.match(line) is not None for line in lines) >= 2 * len(lines)


@lru_cache(maxsize=256)
def _literal_kind(literal: str) -> tuple[bool, bool, int]:
    """(is a whole command, looks like a pattern, words when it reads like a sentence): worked out once per string, because
    ten thousand matches can stand in the same one."""
    sentence = literal.count(" ") >= 5 and not re.search(r"https?://", literal)
    return (bool(_WHOLE_COMMAND.match(literal) and not re.search(r"\[\^|\\[sbS]|\)\?", literal)),
            bool(REGEX_LIKE.search(literal) and not _PATH_LITERAL.fullmatch(literal)),
            len(re.findall(r"[A-Za-z]{3,}", literal)) if sentence else 0)


_CODE_INSIDE = lazy(r"(?:\\\(|[$#]?\{)[^\n\"'`]{0,300}([\"'`])")


def _string_in_string(text: str, literal: str, pos: int) -> str:
    """The string around pos, where that string stands in code that itself stands in a string: "... \\(shell("curl ..."))"."""
    start = text.find(literal, max(0, pos - len(literal)), pos + len(literal))
    if start < 0 or "{" not in literal and "\\(" not in literal:
        return literal
    found = None
    for m in _CODE_INSIDE.finditer(text, max(start, pos - 2000), pos):
        found = m
    if found is None or (end := text.find(found.group(1), max(pos, found.end()), start + len(literal))) < 0:
        return literal
    return text[found.start(1):end + 1]


def data_string(text: str, pos: int, path: str, context: str) -> bool:
    """A match that is data rather than behavior: inside a regular expression, inside a sentence of prose, or inside
    a string in a test file, on a line whose code does not hand strings to a shell, eval or exec. Detection tools,
    linters and test suites are full of these; a payload passed to exec() is not."""
    literal = enclosing_string(text, pos, path)
    if path.lower().endswith(JS_SUFFIXES) and (_in_regex_literal(text, pos, path) or (literal is not None and _line_has_regex(text, pos))):
        # a detection table: { re: /curl[^|]*\|\s*sh/, label: 'pipe-to-shell (curl|sh)' }
        return not EXEC_ON_LINE.search(_code_part(text, pos))
    if literal is None and path.lower().endswith((".py", ".pyw")):
        literal = _triple_quoted(text, pos)
    if literal is None and context == "code" and is_test_code(path):
        # Only in test suites: elsewhere a stray backtick in a comment must not turn the code after it into "data".
        literal = raw_multiline(text, pos, path)
    if literal is None or EXEC_ON_LINE.search(_code_part(text, pos)):
        return False
    test = context == "code" and is_test_code(path)
    if not test:
        literal = _string_in_string(text, literal, pos)
    command, pattern, words = _literal_kind(literal)
    if not test and (command or _handed_to_shell(text, text.find(literal, max(0, pos - len(literal)), pos + len(literal)))):
        return False
    if pattern:
        return True
    if words >= (8 if context == "autoexec" else 6) and (test or "\n" not in literal or not _is_script(literal)):
        return True  # a sentence: rule descriptions, log messages, help text
    return test


_COMMAND_STRING = lazy(r"\s*(?:sudo\s+)?(?:curl|wget|nslookup|dig|nc|ncat|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|"
                       r"powershell|pwsh|bash|sh)(?:\.exe)?\s+\S", re.I)


def named_in_string(text: str, pos: int) -> bool:
    """A network API or tool named inside a string that is not itself a command line: "fetch", "nslookup " in a
    keyword list, an API name in a message. A string like "curl -d @file https://..." still counts, since that is how
    scripts run commands."""
    literal = enclosing_string(text, pos)
    if literal is None:
        return False
    if EXEC_ON_LINE.search(_code_part(text, pos)):
        return False
    return not _COMMAND_STRING.match(literal[1:-1]) or bool(_ONLY_OPTIONS.fullmatch(literal[1:-1]) and _LIST_GOES_ON.match(text, text.find(literal, max(0, pos - len(literal))) + len(literal)))


_ONLY_OPTIONS = lazy(r"[\w.-]{1,20}(?:\s{1,3}--?[\w-]{1,40}){0,6}\s{0,3}")  # "curl -k", with nothing to fetch
_LIST_GOES_ON = lazy(r"""\s{0,30},\s{0,30}["'][^"'\n:/]{1,60}["']\s{0,30}[,)\]]""")  # followed by another word, not by an address


HASH_COMMENT = (".py", ".pyw", ".sh", ".bash", ".zsh", ".rb", ".pl", ".r", ".yml", ".yaml", ".toml", ".ps1")


SLASH_COMMENT = JS_SUFFIXES + (".go", ".rs", ".java", ".c", ".cc", ".cpp", ".h", ".cs", ".kt", ".swift", ".php", ".dart")


def after_trailing_comment(text: str, pos: int, path: str) -> bool:
    """pos follows a # or // comment marker on its own line, outside every string. Quotes are tracked, so code cannot
    hide behind a quote the way it could if any # counted."""
    low = path.lower()
    marker = "#" if low.endswith(HASH_COMMENT) else "//" if low.endswith(SLASH_COMMENT) else None
    if marker is None:
        return False
    i, quote = text.rfind("\n", 0, pos) + 1, None
    while i < pos:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif text.startswith(marker, i):
            return True
        i += 1
    return False


def in_other_string(text: str, pos: int, path: str) -> bool:
    """pos sits inside a string that began earlier: an example in a docstring or a message, not code."""
    if path.lower().endswith((".py", ".pyw")) and _triple_quoted(text, pos) is not None:
        return True
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    if end - start > LONG_LINE:
        return False
    col = pos - start
    return any(m.start() < col < m.end() for m in _STRING.finditer(text[start:end]))
