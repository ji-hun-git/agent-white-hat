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


_ARRAY = lazy(r"(?<![\w$])([A-Za-z_]\w{0,60})\+?=\(([^()\n]{0,2000})\)")
_SET = lazy(r"(?<![\w-])set\s+--?\s+([^;&|\n]{1,2000})")
_READ = lazy(r"(?<![\w-])read\s+(?:-\w+\s+){0,4}([A-Za-z_]\w*(?:[ \t]+[A-Za-z_]\w*){0,5})\s*<<<\s*(\"[^\"\n]{0,400}\"|'[^'\n]{0,400}'|[^\s;&|]{1,400})")
_PUT = lazy(r"(?<![\w-])(?:export|local|readonly|(?:declare|typeset)(?:\s+-\w+)*)\s+([A-Za-z_]\w*)=(\"[^\"`\n]{0,400}\"|'[^'\n]{0,400}'|[^\s;&|\"'`]{0,400})")
_FUNCTION = lazy(r"(?<![\w$-])(?:function\s+)?([A-Za-z_][\w-]{0,60})\s{0,5}\(\s{0,3}\)\s{0,5}\{([^{}]{0,4000}(?:\$\{[^{}]{0,80}\}[^{}]{0,4000}){0,20})\}")
_LOOP = lazy(r"(?<![\w-])for\s+([A-Za-z_]\w*)\s+in\s+([^;\n]{1,400})[;\n]\s*do\b(.{0,4000}?)\bdone\b", re.S)
_PRINTED = lazy(r"\$\(\s*((?:printf|echo|which|command\s+-v|type\s+-p)\s+[^()`$|;&\n]{1,200})\)|`\s*((?:printf|echo|which|command\s+-v)\s+[^()`$|;&\n]{1,200})`")
_EXPANSION = lazy(r"\$\{(!?)([A-Za-z_]\w*|[1-9])(?:(:?[-=+])([^{}]{0,200})|:\s?(-?\d{1,4})(?::(-?\d{1,4}))?|(##?|%%?)([^{}]{1,100})|(//?)([^{}/]{1,100})/?([^{}]{0,100})|(\^\^?|,,?))?\}")
_ALL_ARGS = lazy(r"\"?\$(?:\{[@*]\}|[@*])\"?")
_ONE_ARG = lazy(r"\$(?:\{([1-9])\}|([1-9])(?!\d))")
_GLOBBED = lazy(r"(?:(?<=[|;&(\n])|^)([^\S\n]{0,9}(?:(?:sudo|exec|command|env|nohup|time)[^\S\n]+)?)((?:/[\w.*?\[\]-]{1,60}){1,8})(?=[\s;|&)]|$)")
# The programs a hidden name is hidden for.
DANGEROUS = ("curl", "wget", "bash", "sh", "zsh", "dash", "rm", "nc", "ncat", "netcat", "python3", "python", "node", "perl", "ruby", "php", "base64", "eval", "cat", "dd", "scp", "ssh", "socat", "openssl", "sudo", "chmod", "crontab", "tar", "env")


def _with_arguments(body: str, words: list[str]) -> str:
    body = _ALL_ARGS.sub(lambda m: " ".join(map(_quoted, words)), body)
    return _ONE_ARG.sub(lambda m: _quoted(words[int(m.group(1) or m.group(2)) - 1]) if len(words) >= int(m.group(1) or m.group(2)) else "", body)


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


def named(text: str, values: dict[str, str]) -> str:
    """The text with program names and words filled in from arrays, positional parameters, functions, loops, read and expansions."""
    if len(text) > LIMIT or not any(c in text for c in "$`*?["):
        return text
    values = dict(values)
    values.setdefault("BASH", "bash")
    for m in _PUT.finditer(text) if "=" in text else ():
        if "$" not in m.group(2):
            values[m.group(1)] = m.group(2).strip("\"'")
    for m in _READ.finditer(text) if "<<<" in text else ():
        names, words = m.group(1).split(), m.group(2).strip("\"'").split()
        for n, name in enumerate(names):
            values[name] = " ".join(words[n:]) if n == len(names) - 1 else words[n] if n < len(words) else ""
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
        text += "".join("\n" + _with_arguments(body, _split(call.group(1))).strip("; \n") for call in calls)
    m = _SET.search(text)
    if m:
        text = text[:m.end()] + _with_arguments(text[m.end():], _split(m.group(1)))
    for m in list(_LOOP.finditer(text))[:6]:
        name, words, body = m.groups()
        used = re.compile(rf"\$(?:\{{{name}\}}|{name}\b)")
        if re.search(rf"(?:^|[|;&(\n])[^\S\n]*\"?\$(?:\{{{name}\}}|{name}\b)", body):  # the loop goes over programs
            text += "".join("\n" + used.sub(lambda _, w=w: w, body).strip("; \n") for w in _split(words)[:6])
    if "${" in text:
        text = _EXPANSION.sub(lambda m: _expand(m, values), text)
    text = re.sub(r"\$BASH\b(?!_)", "bash", text)
    for name, value in values.items():
        if len(value) <= 400 and f"${name}" in text:
            text = re.sub(rf"\${name}\b", lambda m, value=value: value, text)
    if re.search(r"/[\w.-]*[*?\[]", text):
        text = _GLOBBED.sub(_program, text)
    return text[:4 * LIMIT]


_UNKNOWN = lazy(r"^[\"']?(?:\$\{?\w+(?:\[[^\]]{0,20}\])?\}?|\$\{[^}]{1,80}\}|/[\w./-]*[*?\[][\w.*?\[\]/-]*)[\"']?$")


def unknown_program(word: str) -> bool:
    """A program name that stays a variable or a pattern after all that."""
    return bool(_UNKNOWN.match(word)) and not re.fullmatch(r"[\"']?\$\{?(?:PAGER|EDITOR|VISUAL|PYTHON3?|NODE|JQ|MAKE|CC|GREP|SED|AWK|TAR|BROWSER|SORT|CAT|TEE|LESS)\}?[\"']?", word)
