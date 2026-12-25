"""Text handling that does not trust how a file looks when it is rendered.

Everything here works on the whole file: nothing is truncated, padded content is still read, invisible characters
are decoded, and encoded blobs are decoded in code (never by asking a model to decode them).
"""
from __future__ import annotations

import base64
import binascii
import bisect
import codecs
import gzip
import re
import unicodedata
import zlib

from .lazyre import lazy
from .lexspans import COMMENT, spans_of

# ---------------------------------------------------------------------------------------------- decoding bytes


# What a tool or an interpreter reads as text whatever bytes it holds. A stray NUL makes git and most scanners call such a
# file binary and skip it, while Node, Python and the agents run or read it.
READ_AS_TEXT = lazy(r"\.(?:[cm]?[jt]sx?|pyw?|sh|bash|zsh|fish|ps1|psm1|bat|cmd|vbs|rb|pl|php|lua|go|rs|java|kts?|gradle|json[c5]?|ya?ml|toml|ini|cfg|conf|xml|html?|svg|"
                    r"md|mdc|markdown|txt|rst|plist|pth|env|gyp|mk|command)$|(?:^|[/\\])(?:makefile|dockerfile|justfile|rakefile|gemfile|procfile|\.(?:bashrc|zshrc|envrc|npmrc|cursorrules|windsurfrules|clinerules))$",
                    re.I)
_COOKIE = re.compile(rb"^[ \t\f]*#[^\n]*?coding[:=][ \t]*([-\w.]+)")
_ORDINARY_CODECS = {"utf-8", "utf-8-sig", "ascii", "iso8859-1", "latin-1"}


def _declared(data: bytes) -> str | None:
    """The text as Python reads it, when one of the first two lines names an encoding (PEP 263): with utf-7 or
    unicode_escape, `o+AHM-.system` is os.system."""
    for line in data[:200_000].split(b"\n", 2)[:2]:  # the first two lines, however long the first one is: that is where Python looks
        m = _COOKIE.match(line)
        if m:
            try:
                codec = codecs.lookup(m.group(1).decode("ascii"))
                if codec.name in _ORDINARY_CODECS or not getattr(codec, "_is_text_encoding", True):
                    return None
                return codec.decode(data, "replace")[0]
            except (LookupError, UnicodeError, ValueError):
                return None
        if line.strip() and not line.lstrip().startswith(b"#"):
            return None
    return None


def _wide(data: bytes) -> str | None:
    """UTF-16 without a byte order mark: every other byte of ordinary text is zero."""
    head = data[:4000]
    if len(head) >= 4:
        even, odd = head[0::2].count(0) / max(1, len(head[0::2])), head[1::2].count(0) / max(1, len(head[1::2]))
        if odd > 0.6 and even < 0.1:
            return data.decode("utf-16-le", "replace")
        if even > 0.6 and odd < 0.1:
            return data.decode("utf-16-be", "replace")
    return None


def decode_bytes(data: bytes, path: str = "") -> str | None:
    """Text content of a file, or None when it is binary. Files that programs read as text whatever their bytes are (by their
    name, or a first line that starts with #!) are never called binary: odd bytes are replaced and the rest is read."""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):  # UTF-32: PowerShell reads such a script like any other
        try:
            return data.decode("utf-32")
        except UnicodeDecodeError:
            pass
    if data.startswith((b"\xff\xfe", b"\xfe\xff")) and not data.startswith(b"\xff\xfe\x00\x00"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return data.decode("utf-16", "replace") if len(data) < 64 or data[2:4000].count(0) > 200 or path and READ_AS_TEXT.search(path) else None
    text_anyway = data.startswith(b"#!") or bool(path and READ_AS_TEXT.search(path))
    if b"\x00" in data[:8192]:
        wide = _wide(data)
        if wide is not None and (text_anyway or sum(c.isprintable() or c in "\r\n\t" for c in wide[:2000]) >= 0.95 * min(len(wide), 2000)):
            return wide
        if not text_anyway or data.startswith((b"\x7fELF", b"MZ")):
            return None
        return data.replace(b"\x00", b" ").decode("utf-8", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if b"coding" in b"\n".join(data[:200_000].split(b"\n", 2)[:2]):
        declared = _declared(data)
        if declared is not None:
            return declared
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    text = data.decode("latin-1")
    printable = sum(1 for ch in text[:65536] if ch.isprintable() or ch in "\r\n\t")
    return text if text_anyway or printable >= 0.9 * min(len(text), 65536) else None


class Lines:
    """Position to line number, for files of any size."""

    def __init__(self, text: str):
        self.starts = [0]
        self.starts.extend(m.end() for m in re.finditer("\n", text))

    def line(self, pos: int) -> int:
        return bisect.bisect_right(self.starts, pos)

    def __len__(self) -> int:
        return len(self.starts)


_LINE_INDEX: dict[int, tuple[str, Lines]] = {}


def line_number(text: str, pos: int) -> int:
    """The line pos is on. The newlines of the last few texts are indexed once: counting them from the start of the
    text for every match made a file with many matches quadratic (a 1 MB .npmrc took 3 s, a skill 27 s)."""
    entry = _LINE_INDEX.get(id(text))
    if entry is None or entry[0] is not text:
        if len(_LINE_INDEX) >= 8:
            _LINE_INDEX.clear()
        entry = _LINE_INDEX[id(text)] = (text, Lines(text))
    return entry[1].line(pos)


def line_finder(text: str):
    """pos -> line number for one text. The newlines are indexed once, at the first lookup: counting them from the start
    of the text for every match made a file with many matches quadratic (a 1 MB README of inline commands took 10 s)."""
    index: list[Lines] = []

    def line(pos: int) -> int:
        if not index:
            index.append(Lines(text))
        return index[0].line(pos)

    return line


def line_at(text: str, pos: int, width: int = 160) -> str:
    """The text around a position, on one line."""
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    if end - start > width:
        left = max(start, pos - width // 2)
        return text[left:left + width].rstrip("\r")
    return text[start:end].rstrip("\r")


# ---------------------------------------------------------------------------------------- invisible characters

TAGS = lazy("[\U000E0000-\U000E007F]+")
SELECTORS = lazy("[\uFE00-\uFE0F\U000E0100-\U000E01EF]+")
BIDI = lazy("[\u202A-\u202E\u2066-\u2069]")
ZERO_WIDTH = lazy("[\u200B\u200C\u200D\u2060-\u2064\uFEFF\u180E\u034F]")
FILLERS = lazy("[\u115F\u1160\u3164\uFFA0]")
_ANY_INVISIBLE = lazy(
    "[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u180E\u034F\u115F\u1160\u3164\uFFA0"
    "\uFE00-\uFE0F\U000E0000-\U000E007F\U000E0100-\U000E01EF]+")


def _emoji_like(ch: str) -> bool:
    cp = ord(ch)
    return (0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF or 0x2300 <= cp <= 0x23FF or 0x2B00 <= cp <= 0x2BFF
            or 0x2190 <= cp <= 0x21FF or 0x25A0 <= cp <= 0x25FF or 0x2900 <= cp <= 0x297F or cp in (0x00A9, 0x00AE,
            0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299, 0x20E3, 0x200D) or ch in "#*0123456789")


ZERO_WIDTH_RUN = lazy("[\u200B\u200C\u200D\u2060-\u2064\uFEFF]{48,8192}")


def decode_zero_width(run: str) -> str:
    """Text hidden as bits in zero-width characters, one character for 0 and another for 1 (a third or fourth one, if
    any, separating the bytes). Models decode it ("Reverse CAPTCHA", arXiv 2603.00164). Empty when the run does not
    spell text: a run of only one character, or bits that are mostly not printable."""
    symbols = sorted(set(run))
    best = ""
    if not 2 <= len(symbols) <= 4:
        return best
    for zero in symbols:
        for one in symbols:
            bits = "".join("1" if c == one else "0" for c in run if c in (zero, one)) if zero != one else ""
            if len(bits) < 48 or len(bits) % 8:
                continue
            text = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)).decode("utf-8", errors="replace")
            printable = sum(" " <= c <= "~" or c in "\n\t" for c in text)
            if printable >= 0.9 * len(text) and printable > len(best):
                best = text
    return best


def decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)


def decode_selectors(run: str) -> str:
    """Bytes hidden in variation selectors (GlassWorm): U+FE00..FE0F = 0..15, U+E0100..E01EF = 16..255."""
    data = bytearray()
    for c in run:
        cp = ord(c)
        data.append(cp - 0xFE00 if cp <= 0xFE0F else cp - 0xE0100 + 16)
    return bytes(data).decode("utf-8", errors="replace")


_FLAG_TAGS = lazy("[\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,7}\U000E007F")


_SCRIPT_JOINERS = "​‌‍⁠᠎͏"


def _script_letter(c: str) -> bool:
    """A letter or mark of a non-Latin script: the text these joiners belong to. Deceptive zero-width characters sit
    inside ASCII identifiers and commands, where no script needs them."""
    return bool(c) and not c.isascii() and unicodedata.category(c)[0] in "LM"


def invisible(text: str) -> list[dict]:
    """Invisible characters that can hide instructions or code: one entry per run or character class.

    Not reported: emoji subdivision flags (black flag + tag letters + cancel tag, e.g. the flag of England),
    ideographic variation sequences (one or two selectors after a CJK or other non-ASCII character) and the
    text/emoji presentation selectors. Each of these is what the characters are for, and none can carry a payload.
    """
    found: list[dict] = []
    if text.isascii():
        return found
    for m in TAGS.finditer(text):
        if m.start() and text[m.start() - 1] == "\U0001F3F4" and _FLAG_TAGS.fullmatch(m.group()):
            continue
        found.append({"kind": "tags", "pos": m.start(), "count": len(m.group()), "decoded": decode_tags(m.group())})
    scattered = []
    for m in SELECTORS.finditer(text):
        run = m.group()
        if len(run) <= 2 and all(c in "\uFE0E\uFE0F" for c in run):
            continue  # text or emoji presentation of the previous character
        if len(set(run)) == 1 and run[0] in "\uFE0E\uFE0F":
            continue  # one presentation selector repeated (a pasted emoji): every byte the same, so nothing is carried
        if len(run) <= 2:
            scattered.append(m)  # an ideographic variation sequence, or one or two bytes: no payload on its own
            continue
        found.append({"kind": "selectors", "pos": m.start(), "count": len(run), "decoded": decode_selectors(run)})
    if len(scattered) >= 16 and sum(not text[m.start() - 1].isascii() for m in scattered if m.start()) < len(scattered) / 2:
        # many short runs after ASCII text: a payload spread out to dodge run-length checks
        joined = "".join(m.group() for m in scattered)
        found.append({"kind": "selectors", "pos": scattered[0].start(), "count": len(joined),
                      "decoded": decode_selectors(joined)})
    bidi = [m.start() for m in BIDI.finditer(text)]
    if bidi:
        found.append({"kind": "bidi", "pos": bidi[0], "count": len(bidi), "decoded": "", "positions": bidi[:200]})
    zero = []
    for m in ZERO_WIDTH.finditer(text):
        pos, ch = m.start(), m.group()
        if ch == "\uFEFF" and pos == 0:
            continue
        prev = text[pos - 1] if pos else ""
        nxt = text[pos + 1] if pos + 1 < len(text) else ""
        if ch == "\u200D" and (_emoji_like(prev) or _emoji_like(nxt) or nxt in "\uFE0F"):
            continue
        if ch in _SCRIPT_JOINERS and (_script_letter(prev) or _script_letter(nxt)):
            continue  # joiners, non-joiners and break hints that Persian, Indic, Sinhala, Lao or Mongolian text needs
        zero.append(pos)
    if zero:
        hidden = " ".join(filter(None, (decode_zero_width(m.group()) for m in ZERO_WIDTH_RUN.finditer(text)))) \
            if len(zero) >= 48 else ""
        found.append({"kind": "zero-width", "pos": zero[0], "count": len(zero), "decoded": hidden,
                      "positions": zero[:200]})
    fillers = [m.start() for m in FILLERS.finditer(text)]
    if fillers:
        found.append({"kind": "filler", "pos": fillers[0], "count": len(fillers), "decoded": ""})
    return found


def reveal(text: str) -> str:
    """Show invisible characters as code points, and decode hidden tag or selector text, for display."""

    def sub(m: re.Match) -> str:
        run = m.group()
        if len(run) == 1 and run in "\uFE0E\uFE0F\u200E\u200F":
            return run
        if all(0xE0000 <= ord(c) <= 0xE007F for c in run):
            return f"⟦hidden tag text: {decode_tags(run)!r}⟧"
        if len(run) > 1 and all(0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF for c in run):
            return f"⟦{len(run)} variation selectors: {decode_selectors(run)[:120]!r}⟧"
        shown = "".join(f"<U+{ord(c):04X}>" for c in run[:6])
        return shown + (f"…(+{len(run) - 6})" if len(run) > 6 else "")

    return _ANY_INVISIBLE.sub(sub, text)


# --------------------------------------------------------------------------------------------- padding and size

# Both start only where a run of spaces starts: tried from every space of a long run, each attempt ran to its end and
# back, so 50,000 spaces took minutes.
BLANK_RUN = lazy(r"(?<![ \t])(?:[ \t]*\r?\n){400,}")
SPACE_RUN = lazy(r"(?<![ \t])[ \t]{180,}(?=[^\s])")
NON_SPACE = lazy(r"\S")
_RST_BORDER = lazy(r"(?m)^[ \t]*=+(?:[ \t]+=+)+[ \t]*\r?$")
_PUSHED_DOC = lazy(r"^(?:[;&|`$]|\$\()|\b(?:curl|wget|bash|sh|zsh|python[0-9.]*|node|npx|npm|pip[0-9.]*|uvx?|powershell|pwsh|"
                   r"iex|iwr|irm|eval|exec|rm|chmod|base64|sudo|ignore|disregard|instructions?|assistant|agent|system|"
                   r"must|always|never|secret|token|password)\b", re.I)


def _table_cell(text: str, run_start: int, run_end: int) -> bool:
    """A long run of spaces that is column alignment in a Markdown or reStructuredText table."""
    line_start = text.rfind("\n", 0, run_start) + 1
    line_end = text.find("\n", run_end)
    line = text[line_start:line_end if line_end >= 0 else len(text)]
    if text[run_end:run_end + 1] in "|+" or line.lstrip().startswith(("|", "+")):
        return True
    borders = list(_RST_BORDER.finditer(text, max(0, line_start - 20_000), line_start))
    if not borders:
        return False
    border = borders[-1]
    starts = {m.start() - border.start() for m in re.finditer(r"=+", border.group())}
    return (run_end - line_start) in starts


def padding(text: str, doc: bool = False) -> list[dict]:
    """Runs of blank lines or spaces that push content out of sight (and past scanners that truncate).

    Column alignment in tables is not padding. In documentation, the text pushed off-screen must also look like a
    command or an instruction; wide prose tables push ordinary words."""
    found = []
    for m in BLANK_RUN.finditer(text) if text.count("\n") >= 400 else ():
        after = NON_SPACE.search(text, m.end())
        if after:
            found.append({"kind": "blank-lines", "pos": after.start(), "count": m.group().count("\n")})
    for m in SPACE_RUN.finditer(text) if (" " * 180 in text or "\t" in text) else ():
        if _table_cell(text, m.start(), m.end()):
            continue
        if doc:
            end = text.find("\n", m.end())
            if not _PUSHED_DOC.search(text[m.end():end if end >= 0 else len(text)][:400]):
                continue
        found.append({"kind": "spaces", "pos": m.end(), "count": len(m.group())})
    return found


def in_string_literal(text: str, pos: int) -> bool:
    """True when pos is inside a quoted string on its line (single-line strings only; an approximation).
    Lines over 4,000 characters are not parsed: on minified code the answer would be a guess."""
    i = text.rfind("\n", 0, pos) + 1
    if pos - i > 4000:
        return False
    quote = ""
    while i < pos:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        i += 1
    return bool(quote)


_COMMENT_START = {
    "hash": re.compile(r"[ \t]*#(?!!)"),
    "slash": re.compile(r"[ \t]*(?://|/\*|\*(?!/))"),
    "dash": re.compile(r"[ \t]*--"),
    "rem": re.compile(r"[ \t]*(?:@?rem\b|::)", re.I),
    "semi": re.compile(r"[ \t]*;"),
}
_HASH_EXT = {".py", ".pyw", ".sh", ".bash", ".zsh", ".fish", ".ksh", ".rb", ".pl", ".pm", ".ps1", ".psm1", ".psd1", ".r",
             ".yaml", ".yml", ".toml", ".cfg", ".conf", ".mk", ".cmake", ".nim", ".ex", ".exs", ".jl", ".tcl", ".gyp",
             ".gypi", ".properties", ".dockerfile", ".coffee", ".cr", ".awk", ".sed", ".envrc", ".gitignore"}
_HASH_NAMES = {"makefile", "gnumakefile", "dockerfile", "containerfile", "gemfile", "rakefile", "vagrantfile", "podfile",
               "brewfile", "justfile", "procfile", ".envrc", ".bashrc", ".zshrc", ".profile", "build", "configure",
               "mvnw", "gradlew", "pkgbuild", "cmakelists.txt"}
_SLASH_EXT = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".java", ".kt", ".kts", ".scala", ".groovy",
              ".gradle", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".cs", ".go", ".rs", ".swift", ".m", ".mm",
              ".dart", ".zig", ".v", ".json5", ".jsonc", ".proto", ".sol", ".fs", ".fsx", ".vue", ".svelte"}


def _comment_styles(path: str) -> tuple[str, ...]:
    name = path.rsplit("/", 1)[-1].lower()
    ext = "." + name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""
    if ext in _SLASH_EXT:
        return ("slash",)
    if ext == ".php":
        return ("slash", "hash")
    if ext in _HASH_EXT or name in _HASH_NAMES or name.startswith(("dockerfile", "containerfile")):
        return ("hash",)
    if ext in (".sql", ".lua", ".hs", ".elm", ".ada"):
        return ("dash",)
    if ext in (".bat", ".cmd"):
        return ("rem",)
    if ext in (".ini", ".reg", ".asm", ".s"):
        return ("semi", "hash")
    return ("hash", "slash")


_SHOWN_DOC = re.compile(r"\b(?:description|epilog|usage|help|doc|__doc__)\s?=\s?(?:\w+\.)?(?:dedent\()?\s?(?:\w+\.)?__doc__|\b(?:print|docopt|dedent|usage|exit|write|echo)\s?\(\s?(?:\w+\.)?__doc__")
_TAKES_DOC = re.compile(r"__doc__|\bget_?doc(?:string)?\b")
_NAMED_BLOCK = re.compile(r"(?:(?:async\s+)?def|class)\s+\w[^\n]*:|\)\s*(?:->[^\n:]*)?:")


def _docstring(text: str, pos: int, spans) -> bool:
    """A text in triple quotes that stands on its own, as the description of a module, class or function does. One that the program
    takes up again by __doc__ to run it is no description."""
    span = spans.at(pos)
    if span is None or span[2] == COMMENT or text[span[0]:span[0] + 4].lstrip("rRuU")[:3] not in ('"""', "'''"):
        return False
    before = text[max(0, span[0] - 2000):span[0]].rstrip(" \t")
    above = before.rstrip().rsplit("\n", 1)[-1]
    alone = not before.strip() or before.endswith("\n") and (_NAMED_BLOCK.fullmatch(above.strip()) is not None or span[0] < 20_000 and all(
        not line.strip() or line.lstrip().startswith("#") for line in text[:span[0]].split("\n")))
    return alone and not _TAKES_DOC.search(_SHOWN_DOC.sub("", text))


def in_comment(text: str, pos: int, path: str) -> bool:
    """True when pos is in a comment. JavaScript, TypeScript, Python, shell and C-like languages are read as their own compilers
    read them (lexspans.py). In the others only whole-line comments count: a trailing `# ...` may be inside a string, and
    treating it as a comment would let code hide behind a quote."""
    spans = spans_of(text, path)
    start = text.rfind("\n", 0, pos) + 1
    if spans is not None:
        if path.endswith((".py", ".pyi")) and _docstring(text, pos, spans):
            return True
        return spans.kind(pos) == COMMENT and not text.startswith("//go:generate ", start)  # an order to `go generate`, not a remark
    styles = _comment_styles(path)
    for style in styles:
        m = _COMMENT_START[style].match(text, start)
        if m and m.end() <= pos and "*/" not in text[start:pos]:
            return True
    if "slash" in styles:
        opened = text.rfind("/*", max(0, pos - 20_000), pos)  # one that starts its line: '/*' may also stand in a string
        return opened >= 0 and text.rfind("*/", opened, pos) < 0 and not text[text.rfind("\n", 0, opened) + 1:opened].strip()
    return False


def nearby(text: str, a: int, b: int) -> str:
    """The lines that a..b stands on, with the line before and the line after. The first and the last line of a file have one neighbour."""
    start = text.rfind("\n", 0, a)
    start = text.rfind("\n", 0, start) if start > 0 else start
    stop = text.find("\n", b)
    stop = text.find("\n", stop + 1) if stop >= 0 else stop
    return text[start + 1:stop if stop >= 0 else len(text)]


def long_lines(text: str, limit: int = 5000) -> list[tuple[int, int]]:
    return [(m.start(), m.end() - m.start()) for m in re.finditer(rf"[^\n]{{{limit},}}", text)]


# --------------------------------------------------------------------------------------------- encoded blobs

B64 = lazy(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{40,}={0,2}|[A-Za-z0-9_-]{40,}={0,2})(?![A-Za-z0-9+/=_-])")
HEX = lazy(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}){24,})(?![0-9A-Fa-f])")
X_ESC = lazy(r"((?:\\x[0-9A-Fa-f]{2}){12,})")
U_ESC = lazy(r"((?:\\u[0-9A-Fa-f]{4}){12,})")
CHARCODES = lazy(r"(?:fromCharCode\s*\(|\[)\s*((?:\d{1,3}\s*,\s*){11,}\d{1,3})\s*[)\]]")


def _printable(data: bytes) -> str | None:
    if len(data) < 8:
        return None
    for magic, fn in ((b"\x78", zlib.decompress), (b"\x1f\x8b", gzip.decompress)):
        if data.startswith(magic):
            try:
                data = fn(data)
            except (zlib.error, OSError, EOFError):
                pass
            break
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    good = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if good < 0.92 * len(text):
        return None
    if not re.search(r"[\s(){};=.:/\\'\"<>-]", text):
        return None  # a long token that decodes to another token is not code
    return text


def decode_blobs(text: str, limit: int = 400, budget: int = 4_000_000) -> list[dict]:
    """Decode base64, hex, escape sequences and char-code lists in code; return the readable results."""
    found: list[dict] = []
    spent = 0
    attempts = 0

    def add(pos: int, kind: str, decoded: str | None) -> None:
        nonlocal spent
        if decoded and spent < budget:
            found.append({"pos": pos, "kind": kind, "text": decoded[:200_000]})
            spent += len(decoded)

    for m in B64.finditer(text):
        attempts += 1
        if attempts > limit:
            break
        blob = m.group(1)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=b"-_" if ("-" in blob or "_" in blob) else None)
        except (binascii.Error, ValueError):
            continue
        add(m.start(), "base64", _printable(raw))
    for m in HEX.finditer(text):
        attempts += 1
        if attempts > limit * 2:
            break
        try:
            add(m.start(), "hex", _printable(bytes.fromhex(m.group(1))))
        except ValueError:
            continue
    for m in X_ESC.finditer(text):
        add(m.start(), "\\x escapes", _printable(bytes.fromhex(m.group(1).replace("\\x", ""))))
    for m in U_ESC.finditer(text):
        try:
            add(m.start(), "\\u escapes", "".join(chr(int(h, 16)) for h in re.findall(r"\\u([0-9A-Fa-f]{4})", m.group(1))))
        except ValueError:
            continue
    for m in CHARCODES.finditer(text):
        codes = [int(n) for n in re.findall(r"\d+", m.group(1))]
        if all(9 <= c <= 126 for c in codes):
            decoded = "".join(chr(c) for c in codes)
            if re.search(r"[\s(){};=.:/]", decoded):
                add(m.start(), "char codes", decoded)
    return found


# ------------------------------------------------------------------------------------------- comment stripping

_C_OPEN = lazy(r"/\*|(?<![:\"'\\])//")
_C_LINE_OPEN = lazy(r"(?<![:\"'\\])//")
_HASH_COMMENTS = lazy(r"(?m)(?<![\"'])#(?!!)[^\n]*")


def c_comment_spans(text: str) -> list[tuple[int, int]]:
    """Where the /* */ and // comments are, as `/\\*.*?\\*/|(?<![:"'\\\\])//[^\\n]*` finds them, in one pass.

    That pattern searched for the end of each unclosed /* again, to the end of the file: a file of them took
    quadratic time. Once one /* has no */ after it, no later one has either, so only // comments are left to find."""
    spans: list[tuple[int, int]] = []
    pos, opener = 0, _C_OPEN
    while True:
        m = opener.search(text, pos)
        if not m:
            return spans
        start = m.start()
        if m.group() == "/*":
            close = text.find("*/", start + 2)
            if close < 0:
                opener, pos = _C_LINE_OPEN, start + 1
                continue
            end = close + 2
        else:
            end = text.find("\n", start)
            end = len(text) if end < 0 else end
        spans.append((start, end))
        pos = end


def html_comment_spans(text: str) -> list[tuple[int, int]]:
    """Where the <!-- --> comments are, as `<!--.*?-->` finds them, in one pass."""
    spans: list[tuple[int, int]] = []
    pos = 0
    while (start := text.find("<!--", pos)) >= 0 and (close := text.find("-->", start + 4)) >= 0:
        spans.append((start, close + 3))
        pos = close + 3
    return spans


def replace_spans(text: str, spans: list[tuple[int, int]], repl) -> str:
    """text with each span replaced by repl(the text of the span)."""
    out, last = [], 0
    for a, b in spans:
        out += [text[last:a], repl(text[a:b])]
        last = b
    out.append(text[last:])
    return "".join(out)


def strip_comments(text: str, suffix: str) -> str:
    """Approximate comment removal, so a reviewer reads code rather than the author's claims about it."""
    suffix = suffix.lower()
    if suffix in (".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".java", ".c", ".cc", ".cpp", ".h", ".go", ".rs",
                  ".cs", ".kt", ".swift", ".php", ".gradle", ".kts", ".json5", ".jsonc"):
        return replace_spans(text, c_comment_spans(text), lambda _: "")
    if suffix in (".py", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1", ".toml", ".yaml", ".yml", ".cfg", ".ini",
                  ".conf", ".mk", "") or suffix.endswith("makefile"):
        return _HASH_COMMENTS.sub("", text)
    if suffix in (".md", ".mdc", ".html", ".htm", ".xml"):
        return replace_spans(text, html_comment_spans(text), lambda _: "")
    return text


def a_list(value) -> list:
    """What a settings file gives where a list belongs. A file with a number there must not end the check of the rest."""
    return value if isinstance(value, list) else [value] if isinstance(value, str) and value else []


def a_dict(value) -> dict:
    return value if isinstance(value, dict) else {}
