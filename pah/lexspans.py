"""Where a script's comments, strings and regular expressions are, read the way its own language reads them.

The rules treat a match in a comment as talk about code. Guessing from the start of a line is not enough: '/*' in the string
'src/**/*.js' opens no comment, code may follow '/**/' on the same line, and a line starting with '#' may close a quote that
an earlier line opened. This reads a file once, left to right, in time linear in its size. Where a language is ambiguous for
a reader without a parser ('/' after a bracket is a division or a regular expression), the span is marked UNSURE, and
nothing is excused inside it.
"""
from __future__ import annotations

import bisect

from .lazyre import lazy

COMMENT, STRING, TEMPLATE, REGEX, UNSURE = "comment", "string", "template", "regex", "unsure"

JS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
C_LIKE = (".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".cs", ".go",
          ".swift", ".m", ".mm", ".dart", ".proto", ".sol", ".jsonc", ".json5", ".rs", ".zig", ".v", ".fs", ".fsx")
PYTHON = (".py", ".pyw", ".pyi")
SHELL = (".sh", ".bash", ".zsh", ".ksh", ".envrc", ".bashrc", ".zshrc", ".profile", ".bats")

_MARKUP_GOES_ON = lazy(r"[{}>]|<(?=[/A-Za-z>])")
_JS_MARK = lazy(r"[\"'`/{}]")
_PY_MARK = lazy(r"[\"'#]")
_SH_MARK = lazy(r"\$'|[\"'\\#()`]|<<-?[ \t]*['\"\\]?[A-Za-z_]")
_LINE_END = lazy(r"[\n\r\u2028\u2029]")
_DQ = lazy(r"\"(?:[^\"\\\n\r]|\\[\s\S])*\"")
_SQ = lazy(r"'(?:[^'\\\n\r]|\\[\s\S])*'")
_REGEX = lazy(r"/(?![*/])(?:[^\\/\[\n\r]|\\[^\n\r]|\[(?:[^\]\\\n\r]|\\[^\n\r]){0,2000}\]){1,4000}/[a-z]{0,8}")
_TEMPLATE_STOP = lazy(r"`|\$\{|\\")
_BEFORE_REGEX = lazy(r"(?:^|[^\w$.])(?:return|typeof|case|in|of|delete|void|throw|new|else|do|yield|await|instanceof)$")
_HEREDOC = lazy(r"<<(-?)[ \t]*(['\"\\]?)([A-Za-z_]\w*)\2?")
_DQ_STOP = lazy(r"\$\(|[\"\\`]")
_ANSI_C = lazy(r"\$'(?:[^'\\]|\\[\s\S])*'")


# ----------------------------------------------------------------------------------------------- strings that hold code
#
# f'{'#'}' is one string in Python 3.12, "${"// x"}" one in Kotlin. Whoever reads the quotes one after the other takes the sign in the middle for
# a comment, and the rest of the line, which runs, for something nobody runs.

_PREFIX = lazy(r"(?<!\w)(?:[rR]?[fFtT]|[fFtT][rR])$")
_HOLDS = {"py": "{", "cs": "{", "dollar": "${", "swift": "\\("}
_IN_TEXT = {"py": lazy(r"[\"'\\{}\n]"), "cs": lazy(r"[\"\\{}\n]"), "dollar": lazy(r"[\"'\\\n]|\$\{"), "swift": lazy(r"\\\(|[\"\\\n]")}
_IN_CODE = {"py": lazy(r"[\"'(){}\[\]#:]"), "other": lazy(r"[\"'(){}\[\]]|//|/\*")}
_INTERPOLATES = {".kt": "dollar", ".kts": "dollar", ".groovy": "dollar", ".gradle": "dollar", ".scala": "dollar", ".dart": "dollar", ".cs": "cs", ".fs": "cs", ".fsx": "cs", ".swift": "swift"}
_RAW = lazy(r"(?:r(#{0,20})|(#{1,20})|(\$?@\$?)|(?:u8|[uUL])?R)$")
_RAW_NAME = lazy(r"\"([^\s()\\\"]{0,16})\(")
_LETTER = lazy(r"'(?:[^'\\\n\r]|\\[^\n\r]{1,12}?)'")


def _holding_end(text: str, at: int, kind: str, cuts: list | None = None) -> int:
    """Where a string that may hold code ends, its closing quotes included; below zero when it is not closed: ~(how far it was read).
    cuts: takes (start, end, closing bracket) of each piece of code that stands in it."""
    first = text[at] * 3 if text.startswith(text[at] * 3, at) else text[at]
    stack: list = [first]  # a string: its quotes, or ":" for the format after a value; code inside one: how many brackets are open
    i, opening = at + len(first), _HOLDS[kind]
    opened = value_end = 0
    while True:
        top = stack[-1]
        if isinstance(top, str):
            m = _IN_TEXT[kind].search(text, i)
            if m is None:
                return ~len(text)
            c, i = m.group(), m.end()
            if c == opening:
                if len(c) == 1 and top != ":" and text.startswith(c, i):
                    i += 1  # {{ is a bracket
                else:
                    stack.append(0)
                    if len(stack) == 2:
                        opened, value_end = i, 0
            elif c == "\\":
                if kind == "py" and text.startswith("N{", i):
                    i = text.find("}", i) + 1 or i
                elif not (kind == "py" and text.startswith("{", i)):
                    i += 1
            elif c == "}":
                if top == ":":
                    stack[-2:] = []
                    if cuts is not None and len(stack) == 1:
                        cuts.append((opened, value_end, i - 1))
            elif c == "\n":
                if len(top) == 1 and top != ":":
                    return ~i
            elif top == ":":
                return ~i
            elif text.startswith(top, m.start()):
                i = m.start() + len(top)
                stack.pop()
                if not stack:
                    return i
            continue
        m = _IN_CODE["py" if kind == "py" else "other"].search(text, i)
        if m is None:
            return ~len(text)
        c, i = m.group(), m.end()
        if c in ("#", "//"):
            e = _LINE_END.search(text, i)
            if e is None:
                return ~len(text)
            i = e.end()
        elif c == "/*":
            i = text.find("*/", i) + 2
            if i < 2:
                return ~len(text)
        elif c in "\"'":
            quotes = c * 3 if text.startswith(c * 3, m.start()) else c
            if _PREFIX.search(text, max(0, m.start() - 3), m.start()) if kind == "py" else c == '"' or kind == "dollar":
                stack.append(quotes)
                i = m.start() + len(quotes)
            elif len(quotes) == 3:
                i = text.find(quotes, m.start() + 3) + 3
                if i < 3:
                    return ~len(text)
            else:
                s = (_DQ if c == '"' else _SQ).match(text, m.start())
                i = s.end() if s else i
        elif c == ":":
            if not top:
                stack.append(":")
                if len(stack) == 3:
                    value_end = i - 1
        elif c in "([{":
            stack[-1] += 1
        elif top:
            stack[-1] -= 1
        elif c == ("(" if opening == "\\(" else "{").translate({40: 41, 123: 125}):
            stack.pop()
            if cuts is not None and len(stack) == 1:
                cuts.append((opened, i - 1, i - 1))


def _raw_end(text: str, at: int, suffix: str) -> int:
    """Where a string in which a backslash is a backslash ends: r"C:\\" in Rust, @"C:\\" in C#. 0 when this is none."""
    before = _RAW.search(text, max(0, at - 24), at)
    if not before:
        return 0
    marks = before.group(1) or before.group(2) or ""
    if suffix in (".cs", ".fs", ".fsx") and before.group(3):
        i = at + 1
        while (i := text.find('"', i)) >= 0:
            if not text.startswith('""', i):
                return i + 1
            i += 2
        return 0
    if suffix == ".rs" and before.group(1) is not None or suffix == ".swift" and before.group(2):
        return text.find('"' + marks, at + 1) + 1 + len(marks) if text.find('"' + marks, at + 1) >= 0 else 0
    if suffix == ".dart" and before.group(1) == "":
        return text.find(text[at], at + 1) + 1
    if suffix in (".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp") and before.group().endswith("R") and (name := _RAW_NAME.match(text, at)):
        end = text.find(")" + name.group(1) + '"', name.end())
        return end + len(name.group(1)) + 2 if end >= 0 else 0
    return 0


def _js(text: str, slash_regex: bool, suffix: str = "") -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    raw_ticks, holds = suffix == ".go", _INTERPOLATES.get(suffix, "")
    holds = holds if holds and _HOLDS[holds] in text else ""
    left = 4 * len(text) + 10_000  # characters that may be read in vain for strings that never close
    n, i = len(text), 0
    stack: list[int] = []  # a template literal's ${ ... }: how many braces are open inside it
    no_block_end = False
    template_from = -1

    def template(at: int) -> int:
        """Read a template literal from at (just after ` or }); returns where code goes on."""
        while True:
            m = _TEMPLATE_STOP.search(text, at)
            if m is None:
                return -1
            if m.group() != "`" and raw_ticks:
                at = m.end()  # Go: nothing is special inside backticks
            elif m.group() == "\\":
                at = m.end() + 1
            elif m.group() == "`":
                spans.append((template_from, m.end(), TEMPLATE))
                return m.end()
            else:
                spans.append((template_from, m.end(), TEMPLATE))
                stack.append(0)
                return m.end()

    while i < n:
        m = _JS_MARK.search(text, i)
        if m is None:
            break
        at, c = m.start(), m.group()
        i = at + 1
        if c in "{}":
            if stack:
                if c == "{":
                    stack[-1] += 1
                elif stack[-1]:
                    stack[-1] -= 1
                else:
                    stack.pop()
                    template_from = at
                    i = template(at + 1)
                    if i < 0:
                        break
        elif c == "`":
            template_from = at
            end = template(at + 1)
            if end < 0:  # never closed: the engine would refuse the file, so nothing after it is excused
                break
            i = end
        elif c in "\"'":
            if suffix == ".rs" and c == "'" and not _LETTER.match(text, at):
                continue  # a lifetime: &'a str
            if not slash_regex and at and (end := _raw_end(text, at, suffix)):
                spans.append((at, end, STRING))
                i = end
                continue
            if holds and left > 0 and (c == '"' or suffix in (".dart", ".groovy", ".gradle")) and (holds != "cs" or "$" in text[max(0, at - 3):at]):
                end = _holding_end(text, at, holds)
                if end > 0:
                    spans.append((at, end, STRING))
                    i = end
                    continue
                left -= ~end - at
            if not slash_regex and text.startswith(c * 3, at):  # a text block: Java, Kotlin, Groovy, Swift, Scala, Dart, C#
                end = text.find(c * 3, at + 3)
                if end < 0:
                    break
                spans.append((at, end + 3, STRING))
                i = end + 3
                continue
            s = (_DQ if c == '"' else _SQ).match(text, at)
            if s:
                spans.append((at, s.end(), STRING))
                i = s.end()
        elif slash_regex and text.startswith(("//", "/*"), at) and _in_markup(text, at):
            i = at + 2  # <p>Allowed: image/*, application/pdf</p>
        elif text.startswith("//", at):
            e = _LINE_END.search(text, at)
            i = e.start() if e else n
            spans.append((at, i, COMMENT))
        elif text.startswith("/*", at):
            end = -1 if no_block_end else text.find("*/", at + 2)
            if end < 0:  # an unclosed block comment is an error, not a comment
                no_block_end = True
                i = at + 2
            else:
                spans.append((at, end + 2, COMMENT))
                i = end + 2
        elif slash_regex:
            k = at - 1
            while k >= 0 and text[k] in " \t":
                k -= 1
            before = text[k] if k >= 0 else "\n"
            word = before.isalnum() or before in "_$"
            if word and not _BEFORE_REGEX.search(text[max(0, k - 11):k + 1]):
                continue  # a division
            r = _REGEX.match(text, at)
            if r:
                sure = not (before in ")]}\"'`")
                if sure:
                    spans.append((at, r.end(), REGEX))
                    i = r.end()
                elif any(x in r.group() for x in ("'", '"', "`", "/*", "//")):
                    spans.append((at, r.end(), UNSURE))
                    i = r.end()
    return spans


_TAG = lazy(r"<(/?)([A-Za-z][\w.:-]{0,60})?(?=[\s/>])[^\0]*>")


def _in_markup(text: str, at: int) -> bool:
    """Whether a place in JavaScript is the words between two JSX tags, where // and /* begin no comment."""
    back = max(0, at - 1000)
    shut = text.rfind(">", back, at)
    if shut < 1 or text[shut - 1] == "=" or max(text.rfind("{", shut, at), text.rfind("}", shut, at), text.rfind("<", shut, at)) >= 0:
        return False
    begin = text.rfind("<", max(0, shut - 1000), shut)
    tag = _TAG.fullmatch(text, begin, shut + 1) if begin >= 0 else None
    after = _MARKUP_GOES_ON.search(text, at)
    if not tag or not after or after.group() in ("}", ">") or begin and (text[begin - 1].isalnum() or text[begin - 1] in "_$)]") and not tag.group(1):
        return False
    if tag.group(1) or text[shut - 1] == "/":
        return not text[at - 1].isspace()  # `return <br/> // a comment` or `<b>x</b>image/*`
    return text[shut + 1] != "(" and text.find(f"</{tag.group(2) or ''}", at, at + 20_000) >= 0


def _python(text: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    n, i = len(text), 0
    left = 4 * n + 10_000
    while i < n:
        m = _PY_MARK.search(text, i)
        if m is None:
            break
        at, c = m.start(), m.group()
        if c == "#":
            e = _LINE_END.search(text, at)
            while e and e.group() in "\u2028\u2029":
                e = _LINE_END.search(text, e.end())
            i = e.start() if e else n
            spans.append((at, i, COMMENT))
            continue
        if left > 0 and text[at - 1:at] in ("f", "F", "t", "T", "r", "R") and _PREFIX.search(text, max(0, at - 3), at):
            end = _holding_end(text, at, "py")
            if end > 0:
                spans.append((at, end, STRING))
                i = end
                continue
            left -= ~end - at
        triple = c * 3
        if text.startswith(triple, at):
            end = at + 3
            while True:
                end = text.find(triple, end)
                if end < 0:
                    return spans  # never closed: a syntax error
                back = end - 1
                while back >= at + 3 and text[back] == "\\":
                    back -= 1
                if (end - 1 - back) % 2 == 0:
                    break
                end += 1
            spans.append((at, end + 3, STRING))
            i = end + 3
            continue
        s = (_DQ if c == '"' else _SQ).match(text, at)
        i = s.end() if s else at + 1
        if s:
            spans.append((at, i, STRING))
    return spans


def _shell(text: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    n, i = len(text), 0
    pending: list[tuple[str, bool]] = []
    next_line = -1
    inside: list[int] = []  # "... $( ... ) ...": how many brackets are open in each command inside a string

    def quoted(k: int) -> int:
        """Read on inside double quotes from k; returns where the code goes on, or -1."""
        while True:
            s = _DQ_STOP.search(text, k)
            if s is None or s.group() == "`":  # quotes inside backticks inside quotes: not read, so nothing after is excused
                return -1
            if s.group() == '"':
                return s.end()
            if s.group() == "$(":
                inside.append(0)
                return s.end()
            k = s.end() + 1

    while i < n:
        m = _SH_MARK.search(text, i)
        at = m.start() if m else n
        if pending and at > next_line >= 0:  # the bodies of the here-documents begun on the line that just ended
            pos = next_line + 1
            for word, tabs in pending:
                begin = pos
                while pos < n:
                    end = text.find("\n", pos)
                    end = n if end < 0 else end
                    line = text[pos:end]
                    pos = end + 1
                    if (line.lstrip("\t") if tabs else line).rstrip("\r") == word:
                        break
                spans.append((begin, min(pos, n), TEMPLATE))
            pending, next_line, i = [], -1, min(pos, n)
            continue
        if m is None:
            break
        c = m.group()[0]
        if c in "()`":
            i = at + 1
            if inside and c != "`":
                if c == "(":
                    inside[-1] += 1
                elif inside[-1]:
                    inside[-1] -= 1
                else:
                    if text.rfind("case", max(0, at - 4000), at) > text.rfind("esac", max(0, at - 4000), at):
                        return spans  # the bracket of a case branch looks the same
                    inside.pop()
                    i = quoted(i)
                    if i < 0:
                        return spans
        elif c == "$":
            s = _ANSI_C.match(text, at)
            if s is None:
                return spans
            spans.append((at, s.end(), STRING))
            i = s.end()
        elif c == "\\":
            i = at + 2
        elif c == "#":
            if at == 0 or text[at - 1] in " \t\n\r;&|()":
                e = text.find("\n", at)
                i = n if e < 0 else e
                spans.append((at, i, COMMENT))
            else:
                i = at + 1
        elif c == "'":
            end = text.find("'", at + 1)
            if end < 0:
                break
            spans.append((at, end + 1, STRING))
            i = end + 1
        elif c == '"':
            i = quoted(at + 1)
            if i < 0:
                return spans
            spans.append((at, i, STRING))
        else:
            h = _HEREDOC.match(text, at)
            i = h.end() if h else at + 2
            if h:
                pending.append((h.group(3), bool(h.group(1))))
                next_line = text.find("\n", i)
                if next_line < 0:
                    break
    return spans


class Spans:
    """The spans of one file, looked up by position."""

    def __init__(self, items: list[tuple[int, int, str]]):
        self.items = items
        self.starts = [a for a, _, _ in items]

    def at(self, pos: int) -> tuple[int, int, str] | None:
        i = bisect.bisect_right(self.starts, pos) - 1
        return self.items[i] if i >= 0 and pos < self.items[i][1] else None

    def kind(self, pos: int) -> str:
        found = self.at(pos)
        return found[2] if found else ""


def language(path: str) -> str:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.endswith(JS):
        return "js"
    if name.endswith(C_LIKE):
        return "c"
    if name.endswith(PYTHON):
        return "py"
    return "sh" if name.endswith(SHELL) else ""


_CACHE: dict[int, tuple[str, str, Spans | None]] = {}


def spans_of(text: str, path: str) -> Spans | None:
    """The spans of a file in a language read here, or None. The last few files are kept."""
    lang = language(path)
    if not lang:
        return None
    entry = _CACHE.get(id(text))
    if entry is None or entry[0] is not text or entry[1] != lang:
        if len(_CACHE) >= 8:
            _CACHE.clear()
        items = _python(text) if lang == "py" else _shell(text) if lang == "sh" else _js(text, lang == "js", "" if lang == "js" else "." + path.lower().rpartition(".")[2])
        entry = _CACHE[id(text)] = (text, lang, Spans(items))
    return entry[2]


def without_comments(text: str, path: str) -> str:
    """The text with its comments blanked out, every other character in place."""
    spans = spans_of(text, path)
    if spans is None:
        return text
    out, last = [], 0
    for start, end, kind in spans.items:
        if kind == COMMENT:
            out.append(text[last:start])
            out.append("".join(c if c == "\n" else " " for c in text[start:end]))
            last = end
    return "".join(out) + text[last:] if out else text
