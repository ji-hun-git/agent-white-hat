"""Decoding what code hides, before the rules run: pieces of strings joined, character codes, escapes and ROT13
decoded, members reached through brackets or getattr written plainly, and shell variables expanded.

decoded_items() lists every disguised value with where it is; deobfuscate() returns the text with each one
spelled out and every line in place, so the rules can run on it again.
"""
from __future__ import annotations

import re
import warnings
from functools import lru_cache

from .codectx import JS_SUFFIXES
from .indicators import SECRET_PATHS
from .lazyre import lazy
from .pieces import by_number, chosen, put_together


_LIT = r"(?:'(?:[^'\\\n]|\\.){0,200}'|\"(?:[^\"\\\n]|\\.){0,200}\")"


SPLIT_STRINGS = lazy(
    rf"\[[ \t]*{_LIT}(?:[ \t]*,[ \t]*{_LIT})+[ \t]*,?[ \t]*\][ \t]*\.[ \t]*join\([ \t]*(?:''|\"\")[ \t]*\)"  # a list of quoted pieces joined with ''
    rf"|(?:''|\"\")[ \t]*\.[ \t]*join\([ \t]*[\[(][ \t]*{_LIT}(?:[ \t]*,[ \t]*{_LIT})+[ \t]*,?[ \t]*[\])][ \t]*\)"  # Python's ''.join over quoted pieces
    # quoted pieces added together; a piece that a method, index or format applies to ("&".join(x), "%s" % x) is not
    # literal text, so `scheme + "://" + ".".join(names)` builds nothing that was written out in pieces
    rf"|{_LIT}(?![ \t]*[.\[%(])(?:[ \t]*\+[ \t]*{_LIT}(?![ \t]*[.\[%(]))+")


SPLIT_HINT = lazy(r"['\"][ \t]*\+[ \t]*['\"]|\][ \t]*\.[ \t]*join\([ \t]*(?:''|\"\")|(?:''|\"\")[ \t]*\.[ \t]*join\(")


SENSITIVE_NAMES = {"eval", "function", "constructor", "child_process", "exec", "execsync", "execfile", "execfilesync",
                   "spawn", "spawnsync", "fork", "http", "https", "net", "dns", "tls", "dgram", "env", "process", "require",
                   "atob", "fromcharcode", "writefilesync", "appendfilesync", "system", "popen", "subprocess",
                   "__import__", "__builtins__", "builtins", "getattr", "compile", "b64decode", "urlopen", "urllib",
                   "socket", "powershell", "invoke-expression", "iex", "curl", "wget", "globalthis", "xmlhttprequest",
                   "sendbeacon", "websocket", "importscripts", "settimeout", "setinterval"}


FOLD_LIMIT = 2_000_000


def _literal(lit: str) -> str:
    """The value of a quoted literal. JavaScript escapes Python does not know (\\[) would print a SyntaxWarning."""
    from ast import literal_eval

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            value = literal_eval(lit)
        return value if isinstance(value, str) else lit[1:-1]
    except (ValueError, SyntaxError):
        return lit[1:-1]


def fold_strings(text: str) -> tuple[str, list[tuple[int, str]]]:
    """Join string literals that code splits apart (quoted pieces added together, or joined from a list). Returns the text with the
    pieces joined, every line kept in place, and (position in the original, joined value) for each join."""
    joins: list[tuple[int, str]] = []

    def joined(m: re.Match) -> str:
        value = "".join(_literal(p) for p in re.findall(_LIT, m.group()))
        joins.append((m.start(), value))
        said = repr(value.replace("\n", " "))
        if said[0] == "'" and "'" not in m.group():  # in f'{"a" + "b"}' the other kind of mark would end the text around it
            said = '"' + said[1:-1].replace("\\'", "'").replace('"', '\\"') + '"'
        return said

    return SPLIT_STRINGS.sub(joined, text), joins


CHAR_CODES = lazy(r"String\.fromCharCode\(\s*((?:\d{1,6}\s*,\s*){1,400}\d{1,6})\s*\)"
                  r"|''\.join\(\s*map\(\s*chr\s*,\s*[\[(]\s*((?:\d{1,6}\s*,\s*){1,400}\d{1,6})\s*(?:,\s*)?[\])]\s*\)\s*\)"
                  r"|\bbytes\(\s*\[\s*((?:\d{1,3}\s*,\s*){1,400}\d{1,3})\s*\]\s*\)\.decode\([^)]{0,20}\)")


ESCAPED = lazy(r"(['\"])((?:[^'\"\\\n]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){0,400}?\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})"
               r"(?:[^'\"\\\n]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){0,400})\1")


ESCAPE = lazy(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")


ROT13_PY = lazy(r"(?:__import__\(\s*['\"]codecs['\"]\s*\)|\bcodecs)\.decode\(\s*(['\"])([^'\"\\\n]{1,400})\1\s*,\s*"
                r"['\"]rot[_-]?13['\"]\s*\)")


ROT13_JS_FN = lazy(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=[^\n;]{0,200}?charCodeAt\(\s*(?:0\s*)?\)\s*\+\s*13\b"
                   r"|\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[^}]{0,240}?charCodeAt\(\s*(?:0\s*)?\)\s*\+\s*13\b")


JS_BRACKET = lazy(r"(?<=[\w$)\]])\[\s*(['\"])([A-Za-z_$][\w$]*)\1\s*\]")


PY_GETATTR = lazy(r"\bgetattr\(\s*([A-Za-z_][\w.]*)\s*,\s*(['\"])([A-Za-z_]\w*)\2\s*\)")


SH_ASSIGN = lazy(r"(?:^|(?<=[;&|\n]))[ \t]*([A-Za-z_]\w*)=('[^'\n]*'|\"[^\"$`\n]*\"|[^\s;&|'\"$`()]*)(?=[ \t]*(?:[;&|\n]|$))")


SH_VAR = lazy(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")


SHELL_FILES = (".sh", ".bash", ".zsh", ".ksh")


SHELL_TOOLS = lazy(r"(?<![\w./-])(?:curl|wget|bash|sh|zsh|nc|ncat|python3?|node|base64|powershell|pwsh|eval)(?![\w.-])")


DEOBF_HINT = lazy(r"fromCharCode|map\(\s*chr|bytes\(\s*\[|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|rot[_-]?13|\+\s*13\b"
                  r"|getattr\(|\[\s*['\"][A-Za-z_$]|\$\{?[A-Za-z_]")


SENSITIVE_TEXT = lazy(r"\b(?:curl|wget)\b|\|\s*(?:ba|z)?sh\b|\bnpm\s+publish\b|/-/whoami|\.npmrc\b|\.pypirc\b|\bid_rsa\b"
                      r"|\bchild_process\b|\beval\s*\(|\bexec\s*\(", re.I)


def _rot13(s: str) -> str:
    return s.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                                     "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))


def _quoted(s: str) -> str:
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"


def _from_codes(m: re.Match) -> str:
    try:
        return "".join(chr(int(n)) for n in re.findall(r"\d+", next(g for g in m.groups() if g)))
    except (ValueError, OverflowError):
        return ""


def _unescape(body: str) -> str:
    """Decode the escapes that stand for printable characters. Control characters, quotes and backslashes stay
    escaped, so the literal stays well formed and a control character added as padding cannot stop the decoding."""
    def one(m: re.Match) -> str:
        c = chr(int(m.group(1) or m.group(2), 16))
        return c if c.isprintable() and c not in "'\"\\" else m.group()
    return ESCAPE.sub(one, body)


def _spells_text(body: str) -> bool:
    """Whether some escape stands for a letter or digit, which nothing needs to escape: the escapes are hiding text
    ("http" written as \\x68\\x74\\x74\\x70). Escapes for control characters, as in terminal sequences around a plain
    URL, hide nothing."""
    return any((c := chr(int(m.group(1) or m.group(2), 16))).isascii() and c.isalnum() for m in ESCAPE.finditer(body))


def _printable(s: str) -> bool:
    return bool(s) and all(c.isprintable() or c in "\t\n" for c in s)


def _rot13_functions(text: str) -> list[str]:
    return [m.group(1) or m.group(2) for m in ROT13_JS_FN.finditer(text)]


def _shell_values(text: str) -> dict[str, str]:
    values = {}
    for m in SH_ASSIGN.finditer(text):
        raw = m.group(2)
        values[m.group(1)] = raw[1:-1] if raw[:1] in ("'", '"') else raw
    return _without_circles(values)


def _named_in(value: str, names) -> set[str]:
    return {n for a, b in SH_VAR.findall(value) if (n := a or b) in names}


def _without_circles(values: dict[str, str]) -> dict[str, str]:
    """f='$f$f' and a='$b', b='$a$a' never end: such a value is filled in once, with the names of its circle left out."""
    uses = {name: _named_in(value, values) for name, value in values.items() if "$" in value}
    used_by: dict[str, set[str]] = {name: set() for name in values}
    for name, others in uses.items():
        for other in others:
            used_by[other].add(name)
    circle = set(uses)
    # what remains when everything that leads nowhere, and then everything nobody leads to, is taken away
    for ahead, back in ((uses, used_by), (used_by, uses)):
        left = {n: len(ahead[n] & circle) for n in circle}
        done = [n for n, count in left.items() if not count]
        while done:
            name = done.pop()
            circle.discard(name)
            for other in back[name] & circle:
                left[other] -= 1
                if not left[other]:
                    done.append(other)
    if not circle:
        return values
    return {n: SH_VAR.sub(lambda m: "" if (m.group(1) or m.group(2)) in circle else m.group(), v) if n in circle else v for n, v in values.items()}


_MOST_GROWTH = 100_000


def _filled_once(text: str, values: dict[str, str]) -> str:
    """Values that name each other many times over grow without measure: each is written out where it stands first."""
    seen: set[str] = set()

    def once(m: re.Match) -> str:
        name = m.group(1) or m.group(2)
        if name in seen:
            return ""
        if name in values:
            seen.add(name)
        return values.get(name, m.group())

    return SH_VAR.sub(once, text)


def _expand_shell(text: str, values: dict[str, str]) -> str:
    for _ in range(3):  # a=cu; b=${a}rl; $b
        grows = sum(len(values[n]) for a, b in SH_VAR.findall(text) if (n := a or b) in values)
        new = _filled_once(text, values) if grows > _MOST_GROWTH else SH_VAR.sub(lambda m: values.get(m.group(1) or m.group(2), m.group()), text)
        if new == text:
            break
        text = new
    return text


def _script_filled(text: str) -> list[str]:
    """The lines of a shell script with what its variables hold where they are used, as far as that is known. Where a name may hold one
    thing or another, or a part of it is not known, the line that names a tool the script does not name counts: `A=cu; B=rl; x && A=y; $A$B`,
    `C="curl $OPTIONS"; $C`. An address or a folder with something unknown in it stays a name: it stands in the script for all to read."""
    from .cmdread import MAX
    from .varflow import by_line

    if len(text) > MAX:
        return _expand_shell(text, _shell_values(text)).split("\n")
    out = []
    for now, may_be in by_line(text):
        for new in may_be:
            if set(SHELL_TOOLS.findall(new)) - set(SHELL_TOOLS.findall(now)):
                now = new
        out.append(now)
    return out


def is_sensitive(value: str) -> bool:
    v = value.strip()
    return v.lower() in SENSITIVE_NAMES or "://" in v or bool(SECRET_PATHS.search(v)) or bool(SENSITIVE_TEXT.search(v))


_URL_TOKEN = lazy(r"[A-Za-z][\w+.-]{0,15}://[^\s'\"<>/]{1,100}")


@lru_cache(maxsize=2)
def _escaped_away(text: str) -> str:
    """The text once more with its escaped marks plain: a pattern that says https://api\\.example\\.com/ names the address openly."""
    return "\n" + re.sub(r"\\([^\w\s])", r"\1", text)


def needed_decoding(value: str, text: str, low: str | None = None) -> bool:
    """The sensitive part of a decoded value is not written anywhere in the original text: it was hidden, not just
    wrapped. Code splits long messages with + for line length (`'Check out http://babeljs.io/docs ' + more`), and the
    URL in them sits whole in one piece; an attacker's 'ht' + 'tps://' or 'cu' + 'rl' never spells it out."""
    low = text.lower() if low is None else low
    if "\\" in low:
        low += _escaped_away(low)
    v = re.sub(r"\\[nrt]", " ", value).strip()  # "\\nhttps://…" in a message is a new line, not the letter n
    tokens = [m.group() for m in _URL_TOKEN.finditer(v)] + [m.group() for m in SECRET_PATHS.finditer(v)]
    tokens += [m.group() for m in SENSITIVE_TEXT.finditer(v)]
    if not tokens and v.lower() in SENSITIVE_NAMES:  # a bare name: written plainly only as a whole word
        return not re.search(rf"(?<![\w$]){re.escape(v.lower())}(?![\w$])", low)
    return not tokens or any(t.lower() not in low and not _put_side_by_side(t.lower(), low) for t in tokens)


def _put_side_by_side(token: str, low: str) -> bool:
    """`http://${HOST}:${PORT}` with HOST = "0.0.0.0" next to it: the scheme stands there and so does the whole host, in quotes of its
    own. Nothing was hidden, as it would be with "ht" + "tp://" or a host in pieces."""
    scheme, _, rest = token.partition("://")
    if re.match(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\])(?![\w.-])", rest):
        return True
    host = re.match(r"[\w.-]{4,100}", rest)
    return bool(host) and scheme + "://" in low and any(q + host.group().rstrip(".") + e in low for q in ("\"", "'", "`", "://", "@") for e in ("\"", "'", "`", ":", "/", "}"))


_DOC_HOST = lazy(r"(?:[\w-]+\.)*example\.(?:com|org|net)(?::\d{1,5})?", re.I)


def placeholder_url(value: str) -> bool:
    """A decoded value made sensitive only by URLs on the documentation domains (RFC 2606): example data, not a
    destination. The whole host must be one: example.com.attacker.io, example.com@attacker.io and
    attacker.io\\@example.com all lead somewhere else."""
    urls = _URL_TOKEN.findall(value)
    if not urls:
        return False
    for url in urls:
        host = re.split(r"[\\/?#]", url.split("://", 1)[1], maxsplit=1)[0].rsplit("@", 1)[-1]
        if not _DOC_HOST.fullmatch(host):
            return False
    return not is_sensitive(_URL_TOKEN.sub(" ", value))


def decoded_items(text: str, path: str) -> list[tuple[int, str, str]]:
    """(position, decoded value, how) for every value the code spells in a disguise: pieces, character codes,
    escapes, ROT13, or a shell command assembled from variables."""
    items = [(pos, value, "builds out of pieces") for pos, value in fold_strings(text)[1]] if SPLIT_HINT.search(text) else []
    items += [(pos, value, "builds out of pieces") for pos, value in put_together(text, path)[1]]
    items += chosen(text, path)
    items += by_number(text)
    items += [(m.start(), _from_codes(m), "decodes from character codes") for m in CHAR_CODES.finditer(text)]
    items += [(m.start(), _unescape(m.group(2)), "decodes from escape sequences") for m in ESCAPED.finditer(text)
              if _spells_text(m.group(2))]
    items += [(m.start(), _rot13(m.group(2)), "decodes with ROT13") for m in ROT13_PY.finditer(text)]
    for name in _rot13_functions(text):
        items += [(m.start(), _rot13(m.group(2)), "decodes with ROT13")
                  for m in re.finditer(rf"(?<![\w$.]){re.escape(name)}\(\s*(['\"])([^'\"\\\n]{{1,400}})\1\s*\)", text)]
    if path.lower().endswith(SHELL_FILES):
        values = _shell_values(text)
        if values:
            whole = {v.strip().split(" ")[0] for v in values.values()}  # CURL=curl names the tool in one piece
            at = 0
            for line, expanded in zip(text.split("\n"), _script_filled(text), strict=True):
                tools = set(SHELL_TOOLS.findall(expanded)) - set(SHELL_TOOLS.findall(line)) - whole if expanded != line else ()
                if tools:
                    items.append((at, " ".join(sorted(tools)) + ": " + expanded.strip()[:120],
                                  "assembles a command from shell variables"))
                at += len(line) + 1
    return items


def deobfuscate(text: str, path: str) -> str:
    """The text with what the code hides spelled out, every line in place: pieces joined, character codes and escapes
    decoded, ROT13 undone where the file carries a decoder, members reached through brackets or getattr written
    plainly, and shell variables expanded."""
    text = put_together(text, path)[0]
    if SPLIT_HINT.search(text):
        text = fold_strings(text)[0]
    text = CHAR_CODES.sub(lambda m: _quoted(_from_codes(m)) if _printable(_from_codes(m)) else m.group(), text)
    text = ESCAPED.sub(lambda m: m.group(1) + _unescape(m.group(2)) + m.group(1), text)
    text = ROT13_PY.sub(lambda m: _quoted(_rot13(m.group(2))), text)
    for name in _rot13_functions(text):
        text = re.sub(rf"(?<![\w$.]){re.escape(name)}\(\s*(['\"])([^'\"\\\n]{{1,400}})\1\s*\)",
                      lambda m: _quoted(_rot13(m.group(2))), text)
    text = PY_GETATTR.sub(lambda m: f"{m.group(1)}.{m.group(3)}", text)
    if path.lower().endswith(JS_SUFFIXES):
        text = JS_BRACKET.sub(lambda m: "." + m.group(2), text)
    if path.lower().endswith(SHELL_FILES) and "$" in text and "=" in text:
        text = "\n".join(_script_filled(text))
    return text
