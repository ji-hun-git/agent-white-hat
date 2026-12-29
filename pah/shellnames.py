"""Which program a command names, when it does not write the name down.

A shell looks a program up after it has undone $'\\x63url', filled in arrays, positional parameters, function arguments, loop
variables and ${x:-sh}, expanded /bin/c?rl and replaced $(printf ...). named() does the same with the text, so the rules see the
name the shell sees. Nothing is run; what it cannot work out it leaves as it stands.
"""
from __future__ import annotations

import fnmatch
import re
import shlex

from .lazyre import lazy

MAY_RUN = "what-may-be-run"  # psread.as_shell() writes it before texts of which nobody can tell whether they are what `iex $made` runs
LIMIT = 40_000  # longer texts are scripts with their own readers; an agent's command is far shorter
WORDCHAR = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./")
_ESC = lazy(r"\\(?:([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|c(.)|([abeEfnrtv\\'\"?]))", re.S)
_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


def _escaped(body: str) -> str:
    def one(m: re.Match) -> str:
        octal, two, four, eight, control, simple = m.groups()
        if octal:
            return chr(int(octal, 8) & 255)
        code = two or four or eight
        if code:
            return chr(int(code, 16)) if int(code, 16) < 0x110000 else ""
        return chr(ord(control) & 31) if control else _SIMPLE.get(simple, simple)
    return _ESC.sub(one, body)


_MARKS = lazy(r"[\\'\"()}`]|\$\{|<<-?(?![<(])|(?<![^\s;&|({])#")
_ANSI = lazy(r"(?:[^'\\]|\\.)*", re.S)
_DOCUMENT_ENDS = lazy(r"[^\S\n]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|(\\)?([\w.+-]+))")


def ticks_as_brackets(text: str, within: str = "(") -> str:
    """`...` written as $(...), as a Unix shell reads it: what stands between has quotation marks of its own, and \\` \\$ \\\\ in it stand for ` $ \\.
    within: "<" for the text of a here-document, in which a quotation mark is a letter like any other."""
    if "`" not in text:
        return text
    out: list[str] = []
    last = at = 0
    stack: list[str] = [within]
    document: tuple[int, int, int, bool] | None = None  # the line on which it is announced ends, it begins, it ends, and whether anything in it is filled in
    while m := _MARKS.search(text, at):
        if document and m.start() > document[0]:
            _, begin, end, filled = document
            if filled:
                out += [text[last:begin], ticks_as_brackets(text[begin:end], "<")]
                last = end
            at, document = end, None
            continue
        sign, at, top = m.group(), m.end(), stack[-1]
        code = top == "("
        if sign == "\\":
            at += 1
        elif sign == "'":
            if code:
                at = _ANSI.match(text, at).end() if text[m.start() - 1:m.start()] == "$" else at
                if (at := text.find("'", at) + 1) == 0:
                    break
        elif sign == '"':
            if top == '"':
                stack.pop()
            elif top != "<":
                stack.append(sign)
        elif sign == "(" and (code or text[m.start() - 1:m.start()] == "$") or sign == "${":
            stack.append(sign[-1])
        elif len(stack) > 1 and (sign == ")" and code or sign == "}" and top == "{"):
            stack.pop()
        elif sign == "`":
            end = at
            while (end := text.find("`", end)) >= 0 and (len(text[at:end]) - len(text[at:end].rstrip("\\"))) % 2:
                end += 1
            if end < 0:
                break
            body = (_IN_QUOTES if '"' in stack else _IN_TICKS).sub(r"\1", text[at:end])
            out += [text[last:m.start()], "$(", ticks_as_brackets(body), "\n)" if "#" in body else ")"]
            last = at = end + 1
        elif code and sign == "#":
            if (at := text.find("\n", at)) < 0:
                break
        elif code and sign[:2] == "<<" and document is None and (word := _DOCUMENT_ENDS.match(text, at)):
            line = text.find("\n", word.end())
            end = text.find("\n" + (word.group(1) or word.group(2) or word.group(4)), line) if line >= 0 else -1
            if end >= 0:
                at, document = word.end(), (line, line + 1, max(end, line + 1), word.group(4) is not None and not word.group(3))
    return "".join(out) + text[last:]


def _quoted(text: str) -> str:
    return text if text and all(ch in WORDCHAR for ch in text) else "'" + text.replace("'", "'\\''") + "'"


def plain_quotes(text: str) -> str:
    """bash reads $'\\x63url' and $"sh" as ordinary words before it looks a program up."""
    if "$'" not in text and '$"' not in text:
        return text
    out: list[str] = []
    i = last = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "'":
            j = text.find("'", i + 1)
            i = n if j < 0 else j + 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        elif c == "#" and (not i or text[i - 1] in " \t\n;&|("):  # don't
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c == "$" and text.startswith("$'", i):
            j = i + 2
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                break
            out += [text[last:i], _quoted(_escaped(text[i + 2:j]))]
            i = last = j + 1
        elif c == "$" and text.startswith('$"', i):
            out.append(text[last:i])
            i = last = i + 1
        else:
            i += 1
    return "".join(out) + text[last:]


def _split(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


_IN_TICKS = lazy(r"\\([\\`$])")
_IN_QUOTES = lazy(r"\\([\\`$\"])")
_ARRAY = lazy(r"(?<![\w$])([A-Za-z_]\w{0,60})\+?=\(([^()\n]{0,2000})\)")
_SET = lazy(r"(?<![\w-])set\s+--?\s+([^;&|\n]{1,2000})")
_FUNCTION = lazy(r"(?<![\w$-])(?:function\s+)?([A-Za-z_][\w-]{0,60})\s{0,5}\(\s{0,3}\)\s{0,5}\{([^{}]{0,4000}(?:\$\{[^{}]{0,80}\}[^{}]{0,4000}){0,20})\}")
_LOOP = lazy(r"(?<![\w-])for\s+([A-Za-z_]\w*)\s+in\s+([^;\n]{1,400})[;\n]\s*do\b(.{0,4000}?)\bdone\b", re.S)
_PRINTED = lazy(r"\$\(\s*((?:printf|echo|which|command\s+-v|type\s+-p)\s+[^()`$|;&\n]{1,200})\)|`\s*((?:printf|echo|which|command\s+-v)\s+[^()`$|;&\n]{1,200})`")
_EXPANSION = lazy(r"\$\{(!?)([A-Za-z_]\w*|[1-9])(?:(:?[-=+])([^{}]{0,200})|:\s?(-?\d{1,4})(?::(-?\d{1,4}))?|(##?|%%?)([^{}]{1,100})|(//?)([^{}/]{1,100})/?([^{}]{0,100})|(\^\^?|,,?))?\}")
_ALL_ARGS = lazy(r"\"?\$(?:\{[@*]\}|[@*])\"?")
_ONE_ARG = lazy(r"(\")?\$(?:\{([1-9])\}|([1-9])(?!\d))(?(1)\")")
_ITS_NAME = lazy(r"(\")?\$(?:\{0\}|0(?!\d))(?(1)\")")
_GLOBBED = lazy(r"(?:(?<=[|;&(\n])|^)([^\S\n]{0,9}(?:(?:sudo|exec|command|env|nohup|time)[^\S\n]+)?)((?:/[\w.*?\[\]-]{1,60}){1,8})(?=[\s;|&)]|$)")
# The programs a hidden name is hidden for.
DANGEROUS = ("curl", "wget", "bash", "sh", "zsh", "dash", "rm", "nc", "ncat", "netcat", "python3", "python", "node", "perl", "ruby", "php", "base64", "eval", "cat", "dd", "scp", "ssh", "socat", "openssl", "sudo", "chmod", "crontab", "tar", "env")


def with_arguments(body: str, words: list[str], name: str = "") -> str:
    """The body of a script or a function with $1, $2, "$@" and, when name says it, $0 filled in."""
    if name:
        body = _ITS_NAME.sub(lambda m: _quoted(name) if m.group(1) else name, body)
    body = _ALL_ARGS.sub(lambda m: " ".join(map(_quoted, words)), body)

    def one(m: re.Match) -> str:
        n = int(m.group(2) or m.group(3)) - 1
        word = words[n] if n < len(words) else ""
        return _quoted(word) if m.group(1) or not set(word) & set(" \t") else word  # without quotation marks it falls apart into words
    return _ONE_ARG.sub(one, body)


def _expand(m: re.Match, values: dict[str, str]) -> str:
    """${x:-sh}, ${x:0:4}, ${x#pre}, ${x%post}, ${x/a/b}, ${x,,}, ${!x}"""
    indirect, name, default, word, start, length, strip, pattern, swap, old, new, case = m.groups()
    value = values.get(name)
    if indirect and value is not None:
        value = values.get(value)
    if default:
        if default[-1] == "+":
            return word if value else ""
        return value if value or value is not None and default[0] != ":" else word.strip("\"'")
    if value is None:
        return m.group()
    if start is not None:
        value = value[int(start):]
        return value if length is None else value[:int(length)]
    if strip:
        cuts = range(len(value) + 1) if strip in ("#", "%%") else range(len(value), -1, -1)
        for at in cuts:
            part = value[:at] if strip[0] == "#" else value[at:]
            if fnmatch.fnmatchcase(part, pattern):
                return value[at:] if strip[0] == "#" else value[:at]
        return value
    if swap:
        return value.replace(old, new) if len(swap) == 2 else value.replace(old, new, 1)
    if case:
        return value.upper() if case[0] == "^" else value.lower()
    return value


def _printed(m: re.Match) -> str:
    from .shellfold import _source

    said = (m.group(1) or m.group(2)).strip()
    if re.match(r"which|command|type", said):
        name = said.split()[-1]
        return name if all(ch in WORDCHAR for ch in name) else m.group()
    text = _source(said)
    return text if text and len(text) < 200 and "\n" not in text.strip("\n") and not re.search(r"[|;&<>$`]", text) else m.group()


def _program(m: re.Match) -> str:
    path = m.group(2)
    if not re.search(r"[*?\[]", path):
        return m.group()
    name = path.rsplit("/", 1)[-1]
    if not re.search(r"[*?\[]", name):
        return m.group() if name not in DANGEROUS else m.group(1) + name
    if len(re.sub(r"\[[^\]]*\]|[*?]", "", name)) == 0 and len(name) > 6:
        return m.group()
    found = next((p for p in DANGEROUS if fnmatch.fnmatchcase(p, name)), None)
    return m.group(1) + found if found else m.group()


def named(text: str) -> str:
    """The text with program names and words filled in from arrays, positional parameters, functions, loops and expansions. Variables are filled in before (varflow.py)."""
    if len(text) > LIMIT or not any(c in text for c in "$`*?["):
        return text
    if "`" in text or "$(" in text:
        text = _PRINTED.sub(_printed, text)
    arrays = {m.group(1): _split(m.group(2)) for m in _ARRAY.finditer(text)} if "=(" in text else {}
    for name, words in arrays.items():
        whole = " ".join(map(_quoted, words))
        text = re.sub(rf"\"?\$\{{{name}\[[@*]\]\}}\"?", lambda m, whole=whole: whole, text)
        text = re.sub(rf"\$\{{{name}\[(\d{{1,3}})\]\}}", lambda m, words=words: words[int(m.group(1))] if int(m.group(1)) < len(words) else "", text)
        text = re.sub(rf"\$(?:\{{{name}\}}|{name}\b)", lambda m, words=words: words[0] if words else "", text)
    for m in list(_FUNCTION.finditer(text))[:12] if "$" in text else ():
        name, body = m.groups()
        if not re.search(r"\$[\d@*{]", body):
            continue
        calls = list(re.finditer(rf"(?:(?<=[;&|\n(}}])|(?<=[;&|\n(}}] ))[^\S\n]*{re.escape(name)}[^\S\n]+([^;&|\n()]{{1,400}})", text[m.end():]))[:6]
        text += "".join("\n" + with_arguments(body, _split(call.group(1))).strip("; \n") for call in calls)
    m = _SET.search(text)
    if m:
        text = text[:m.end()] + with_arguments(text[m.end():], _split(m.group(1)))
    for m in list(_LOOP.finditer(text))[:6]:
        name, words, body = m.groups()
        used = re.compile(rf"\$(?:\{{{name}\}}|{name}\b)")
        if re.search(rf"(?:^|[|;&(\n])[^\S\n]*\"?\$(?:\{{{name}\}}|{name}\b)", body):  # the loop goes over programs
            text += "".join("\n" + used.sub(lambda _, w=w: w, body).strip("; \n") for w in _split(words)[:6])
    if "${" in text:
        text = _EXPANSION.sub(lambda m: _expand(m, {"BASH": "bash"}), text)
    text = re.sub(r"\$BASH\b(?!_)", "bash", text)
    if re.search(r"/[\w.-]*[*?\[]", text):
        text = _GLOBBED.sub(_program, text)
    return text[:4 * LIMIT]


_UNKNOWN = lazy(r"^[\"']?(?:\$\{?\w+(?:\[[^\]]{0,20}\])?\}?|\$\{[^}]{1,80}\}|/[\w./-]*[*?\[][\w.*?\[\]/-]*)[\"']?$")


def unknown_program(word: str) -> bool:
    """A program name that stays a variable or a pattern after all that."""
    return bool(_UNKNOWN.match(word)) and not re.fullmatch(r"[\"']?\$\{?(?:PAGER|EDITOR|VISUAL|PYTHON3?|NODE|JQ|MAKE|CC|GREP|SED|AWK|TAR|BROWSER|SORT|CAT|TEE|LESS)\}?[\"']?", word)
