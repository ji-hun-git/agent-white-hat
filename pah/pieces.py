"""Strings that code puts together while it runs, spelled out: the pieces of a list joined, constants added up, a text built with +=,
characters given by number, a text written backwards or with letters to be taken out again. In whatever language: what differs between
`strings.Join(parts, "")`, `implode("", $parts)`, `parts.concat()` and `table.concat(parts)` is only the spelling.

Nothing is evaluated: only literals and names that hold one literal are put together, and every line stays where it was.
"""
from __future__ import annotations

import re
from functools import lru_cache

from .lazyre import lazy

_L = r"(?:\b[bruBRUL]{1,2}|@|\$)?(?:\"(?:[^\"\\\n]|\\.){0,1000}\"|'(?:[^'\\\n]|\\.){0,1000}'|`[^`\\\n$]{0,1000}`)"
_LIT = lazy(_L)
_N = r"[A-Za-z_]\w{0,80}"
_LIST = lazy(rf"[\[({{]\s{{0,200}}(?:/\*[^*\n]{{0,80}}\*/\s{{0,40}})?{_L}(?:\s{{0,200}},\s{{0,200}}{_L}){{1,2000}}\s{{0,200}},?\s{{0,200}}[\])}}]")
_WORDS = lazy(r"%w[\[({<]([^\])}>\n]{2,2000})[\])}>]|\bqw\s?[\[({/<]([^\])}/>\n]{2,2000})[\])}/>]")
_SH_LIST = lazy(rf"(?m)^[^\S\n]*(?:(?:local|declare|readonly|typeset)\s+(?:-\w+\s+)?)?({_N})=\(\s{{0,200}}((?:{_L}|[^\s()\"'`$;|&]{{1,400}})(?:\s{{1,200}}(?:{_L}|[^\s()\"'`$;|&]{{1,400}})){{1,2000}})\s{{0,200}}\)")
_SH_ITEM = lazy(rf"{_L}|[^\s()\"'`$;|&]{{1,400}}")

# In front of a list: the call that joins it, or the name it gets.
_JOINS_BEFORE = lazy(rf"(?:(?P<go>\bstrings\.Join\(\s{{0,9}}(?:\[\]string\s?)?)|(?:\b[Ss]tring\.[Jj]oin|\bimplode|(?<![\w.>])join)\(\s{{0,9}}(?P<sep>{_L})\s{{0,9}},\s{{0,9}}(?:new\s[\w\[\]]{{1,20}}\s?|array\s?|List\.of|Arrays\.asList)?|"
                     rf"(?P<none>\btable\.concat\(\s{{0,9}}|\bconcat!\s?|\b[Ss]tring\.[Cc]oncat\s?(?:\(\s?new\s[\w\[\]]{{1,20}}\s?)?|-join\s?@?|\bEnum\.join\(\s{{0,9}}|\bpaste0\s?|\bstr_c\s?|\bstrcat\s?)|(?P<py>{_L})\s?\.\s?join\(\s{{0,9}})$")
_NAMED = lazy(rf"(?<![\w.])[$@]?({_N})\s{{0,9}}(?::\s?[^=\n]{{1,60}}|\[\s?\d{{0,4}}\s?\])?\s{{0,9}}(?::=|=>|<-|=)\s{{0,9}}(?:&|new\s)?[\w<>\[\].:!@ ]{{0,60}}$")
_AFTER = lazy(rf"\s{{0,99}}(?:\.\s?(?:iter|into_iter|to_vec|slice|stream)\(\)\s?)?(?P<back>\.\s?reverse!?(?:\(\))?\s?)?\.\s?(?P<how>joinToString|mkString|joined|join|concat|collect::<String>)\b(?:\(\s{{0,9}}(?:separator\s?[:=]\s?)?(?P<sep>{_L})?\s{{0,9}}\))?")
_USED = lazy(rf"\bstrings\.Join\(\s{{0,9}}(?P<a>{_N})\s{{0,9}},\s{{0,9}}(?P<as>{_L})\s{{0,9}}\)|(?:\b[Ss]tring\.[Jj]oin|\bimplode|(?<![\w.>])join)\(\s{{0,9}}(?P<bs>{_L})\s{{0,9}},\s{{0,9}}[$@]?(?P<b>{_N})\s{{0,9}}\)|"
             rf"\b(?:table\.concat|[Ss]tring\.[Cc]oncat|Enum\.join|paste0|str_c)\(\s{{0,9}}(?P<c>{_N})\s{{0,9}}(?:,\s{{0,9}}(?:collapse\s?=\s?)?(?P<cs>{_L})\s{{0,9}})?\)|(?P<ds>{_L})\s?\.\s?join\(\s{{0,9}}(?P<d>{_N})\s{{0,9}}\)|"
             rf"-join\s?\(?\s?\$(?P<e>{_N})\b\)?|\$(?P<f>{_N})\s{{1,3}}-join\s{{1,3}}(?P<fs>{_L})|\"\$\{{(?P<g>{_N})\[\*\]\}}\"|\bprintf\s{{1,3}}(?:--\s)?[\"']?%s[\"']?\s{{1,3}}\"\$\{{(?P<h>{_N})\[@\]\}}\"|"
             rf"\(\s?(?:apply\s{{1,3}}str|(?:str|string|clojure\.string)/join)\s{{1,3}}(?P<i>{_N})\s?\)")
_USED_METHOD = lazy(rf"(?<![\w.$@])[$@]?({_N})(?=\s{{0,99}}(?:\.\s?(?:iter|into_iter|to_vec|slice|stream|reverse)\b[^\n]{{0,20}}?)?\.\s?(?:join|joinToString|mkString|joined|concat|collect::<String>)\b)")

_CODE = r"(?:\b(?:chr|Chr|ChrW|CHR|String\.fromCharCode|string\.char|char|rune|nr2char)\s?\(\s?(?:0[xX][0-9a-fA-F]{1,4}|\d{1,5})(?:\s?,\s?(?:0[xX][0-9a-fA-F]{1,4}|\d{1,5})){0,400}\s?\)|\[char\]\s?(?:0x[0-9a-fA-F]{1,4}|\d{1,5}))"
_PART = rf"(?:{_L}|{_CODE}|\([$@]?{_N}\)|(?<![\w.$])[$@]?{_N}(?![\w(\[.]))"
_OPERATORS = {".php": r"\.", ".phtml": r"\.", ".pl": r"\.", ".pm": r"\.", ".lua": r"\.\.", ".vim": r"\.{1,2}", ".vbs": r"[&+]", ".vba": r"[&+]", ".bas": r"[&+]", ".vb": r"[&+]", ".au3": r"&", ".ahk": r"\.", ".ex": r"<>", ".exs": r"<>",
              ".jl": r"\*", ".nim": r"&", ".hs": r"\+\+", ".elm": r"\+\+", ".ml": r"\^", ".fs": r"\+"}
_CONST = lazy(rf"(?<![\w.$@>-])[$@]?({_N})(?:\s?:\s?[^=\n,;(){{}}]{{1,40}}|\s?\[\])?\s{{0,20}}(?::=|=|<-)\s{{0,20}}({_L})\s{{0,20}}(?=[;,\n)}}]|$|//|#)")
_SET = lazy(rf"(?<![\w.$@>-])[$@]?({_N})(?:\s?:\s?[^=\n,;(){{}}]{{1,40}}|\s?\[\])?\s{{0,20}}(:=|<-|<<|(?:\.\.|[-+*/.&|^?~]{{1,3}})?=)(?![=~>])")
_FORMATS = lazy(rf"(?:\bformat!\s?\(|\b(?:fmt\.Sprintf|String\.format|string\.Format|string\.format|sprintf|Sprintf)\s?\()\s{{0,20}}({_L})((?:\s{{0,20}},\s{{0,20}}(?:{_L}|[$@]?{_N})){{1,60}})\s{{0,20}},?\s{{0,20}}\)")
_PLACE = lazy(r"\{\d{0,2}\}|%[sv]")
_BACKWARDS = lazy(rf"({_L})\s?(?:\.\s?split\(\s?(?:''|\"\")\s?\)\s?\.\s?reverse\(\s?\)\s?\.\s?join\(\s?(?:''|\"\")\s?\)|\[\s?::\s?-1\s?\]|\.\s?reverse\b(?:\(\))?|\.\s?chars\(\)\s?\.\s?rev\(\)\s?\.\s?collect(?:::<String>)?\(\))|\b(?:strrev|string\.reverse|StrReverse|reverse)\(\s?({_L})\s?\)")
_TAKEN_OUT = lazy(rf"({_L})\s?\.\s?(?:replace|replaceAll|Replace|gsub|delete|tr)\(\s?(?:/([^/\\\n+*?{{(|]{{1,30}})/[gi]{{0,2}}|({_L}))\s?(?:,\s?({_L})\s?)?\)|\bstr_replace\(\s?({_L})\s?,\s?({_L})\s?,\s?({_L})\s?\)")
_HINT = lazy(r"\b[Jj]oin|-join|\.\s?(?:concat|mkString|collect::<String>)\b|\bconcat!|table\.concat|[Ss]tring\.[Cc]oncat|implode|\[\*\]|\[@\]|\bapply str\b|paste0|str_c")
_NUMBERS = lazy(r"[\[({]\s{0,40}((?:0[xX][0-9a-fA-F]{2}|\d{2,3})(?:\s{0,40},\s{0,40}(?:0[xX][0-9a-fA-F]{2}|\d{2,3})){5,4000})\s{0,40},?\s{0,40}[\])}]")
_ESCAPED = lazy(r"\\(?:x([0-9a-fA-F]{2})|u\{?([0-9a-fA-F]{4,6})\}?|(\d{3})|(.))")
_PLAIN = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b"}


def said(literal: str, decimal: bool = False) -> str:
    """What a literal holds. decimal: \\104 is a number of ten digits (Lua), not of eight."""
    start = min((i for i in (literal.find(q) for q in "\"'`") if i >= 0), default=0)
    body = literal[start + 1:-1]
    if "\\" not in body or "r" in literal[:start].lower() or literal[:1] == "@":
        return body

    def one(m: re.Match) -> str:
        code = m.group(1) or m.group(2)
        if code:
            return chr(min(int(code, 16), 0x10FFFF))
        if m.group(3):
            return chr(int(m.group(3), 10 if decimal or not re.fullmatch("[0-7]{3}", m.group(3)) else 8) & 0x10FFFF)
        return _PLAIN.get(m.group(4), m.group(4))

    return _ESCAPED.sub(one, body)


def quoted(value: str, around: str = "") -> str:
    """The value as a literal, followed by the line breaks that stood where it is put. It gets the quotation marks that were used there:
    in f"Choose {', '.join(NAMES)}" the other kind would end the text around it."""
    mark = "'" if "'" in around and '"' not in around else '"'
    return mark + value.replace("\\", "\\\\").replace(mark, "\\" + mark).replace("\n", "\\n").replace("\r", "\\r") + mark + "\n" * around.count("\n")


def _numbers(text: str) -> str:
    return "".join(chr(min(int(n, 0), 0x10FFFF)) for n in re.findall(r"0[xX][0-9a-fA-F]+|(?<![\w])0*[1-9]\d*|(?<!\w)0(?!\w)", text) if not (n[:1] == "0" and n[1:2].isdigit()))


def _readable(value: str) -> bool:
    return bool(value) and all(c.isprintable() or c in "\t\n\r" for c in value)


_INDEXED = lazy(rf"(?:(?<![\w.$@])|(?<=\.\.))(?P<cast>string\(\s?|String\(\s?|str\(\s?|chr\(\s?)?[$@]?(?P<name>{_N})(?:\s?\.\s?(?:charAt|at|get|char_at|substr)\(\s?(?P<b>\d{{1,4}})\s?(?:,\s?1\s?)?\)|\s?\[\s?(?P<a>\d{{1,4}})\s?\])(?!\s?(?:=(?!=)|:=|\[|\+\+|--))(?(cast)\s?\))")
_SOUNDS_LIKE_IT = lazy(r"https?://[\w-]|/bin/\w|\b(?:curl|wget|powershell|certutil|osascript)\s|\.ssh/|\.aws/|child_process|\bIEX\b|Invoke-", re.I)


def _picked(text: str, low: str) -> str:
    """Pieces taken out of a list or a string by number: b[3] + b[4] + b[5] is "c" + "u" + "r"."""
    text = _looked_up(text)
    indexed = _INDEXED_ROUND if low.endswith((".scala", ".sc", ".sbt", ".vb", ".vbs", ".bas", ".vba")) else _INDEXED
    found = [m for m, _ in zip(indexed.finditer(text), range(20_000), strict=False)]
    if len(found) < 2:
        return text
    named = {m.group("name") for m in found}
    lists: dict[str, list[str] | None] = {}
    for m in _LIST.finditer(text):
        before = _NAMED.search(text, max(0, m.start() - 160), m.start())
        if before and before.group(1) in named:
            lists[before.group(1)] = None if before.group(1) in lists else [said(s) for s in _LIT.findall(m.group())]
    for m in _SH_LIST.finditer(text) if "=(" in text else ():
        if m.group(1) in named:
            lists[m.group(1)] = None if m.group(1) in lists else [said(s) if s[:1] in "\"'" else s for s in _SH_ITEM.findall(m.group(2))]
    for m in _OPEN_LIST.finditer(text) if low.endswith((".ps1", ".psm1", ".rb", ".py")) else ():
        if m.group(1) in named:
            lists[m.group(1)] = None if m.group(1) in lists else [said(s) for s in _LIT.findall(m.group(2))]
    alone = {name: value for name, value in _constants(text)[0].items() if name in named and len(value) >= 8 and name not in lists} if len(named - set(lists)) else {}
    used: dict[str, int] = {}
    for m in found:
        used[m.group("name")] = used.get(m.group("name"), 0) + 1
    first = 1 if low.endswith((".lua", ".jl", ".r", ".m")) else 0
    out, last = [], 0
    for m in found:
        name, at = m.group("name"), int(m.group("a") or m.group("b")) - first
        values = lists.get(name) or (alone.get(name) if used[name] >= 6 else None)
        if values and 0 <= at < len(values) and m.start() >= last:
            # "$p[0]$p[1]": the text around it goes on, so the piece stands there without marks of its own
            bare = text[m.start()] == "$" and text[m.start() - 1:m.start()] not in ("{", "(") and '"' not in values[at] and text.count('"', max(text.rfind("\n", 0, m.start()) + 1, m.start() - 2000), m.start()) % 2
            out += [text[last:m.start()], values[at] if bare else quoted(values[at])]
            last = m.end()
    return "".join(out) + text[last:] if out else text


_OPEN_LIST = lazy(rf"(?m)^[^\S\n]{{0,40}}\$?({_N})\s?=\s?({_L}(?:\s?,\s?{_L}){{1,2000}})\s{{0,9}}$")
_INDEXED_ROUND = lazy(rf"(?<![\w.$@])(?P<name>{_N})\((?P<a>\d{{1,4}})(?P<b>)(?P<cast>)\)(?!\s?=(?!=))")
_TABLE = lazy(rf"[{{\[(]\s{{0,200}}(?:[\"':]?{_N}[\"']?\s?(?::|=>|=)\s{{0,20}}{_L}[\s,]{{0,300}}){{2,500}}[}}\])]")
_ENTRY = lazy(rf"[\"':]?({_N})[\"']?\s?(?::|=>|=)\s{{0,20}}({_L})")
_KEYED = lazy(rf"(?:(?<![\w.$@])|(?<=\.\.))[$@]?(?P<name>{_N})(?:\??\.(?P<a>{_N})(?![\w(])|\s?\[\s?(?:[\"'](?P<b>{_N})[\"']|:(?P<c>{_N}))\s?\])(?!\s?=(?!=))")
_GLUED = lazy(r"[+&.{(]\s?$")


def _looked_up(text: str) -> str:
    """Pieces that stand in a table under names: o.a + o.b, `${o.a}${o.b}`, f"{o['a']}{o['b']}". Only where they are put together with
    something: a setting that is used as it is says what it says in its own place."""
    tables: dict[str, dict[str, str] | None] = {}
    for m, _ in zip(_TABLE.finditer(text), range(2000), strict=False):
        if before := _NAMED.search(text, max(0, m.start() - 160), m.start()):
            tables[before.group(1)] = None if before.group(1) in tables else {k: said(v) for k, v in _ENTRY.findall(m.group())}
    if not any(tables.values()):
        return text
    out, last = [], 0
    for m, _ in zip(_KEYED.finditer(text), range(50_000), strict=False):
        table = tables.get(m.group("name"))
        value = table.get(m.group("a") or m.group("b") or m.group("c")) if table else None
        if value and _readable(value) and (_GLUED.search(text, max(0, m.start() - 3), m.start()) or re.match(r"\s?(?:[+}]|\.\s?[$\"'])", text[m.end():m.end() + 4])):
            out += [text[last:m.start()], quoted(value, "'" if '"' in text[max(0, m.start() - 200):m.start()].rpartition("\n")[2] else "")]
            last = m.end()
    return "".join(out) + text[last:] if out else text


def _joined_lists(text: str, js: bool, put: list, items: list) -> None:
    names: dict[str, list[str]] = {}
    twice: set[str] = set()

    def keep(name: str, values: list[str]) -> None:
        if name in names and names[name] != values:
            twice.add(name)
        names[name] = values

    def join(a: int, b: int, values: list[str], sep: str, back: bool = False) -> None:
        value = sep.join(values[::-1] if back else values)
        if _readable(value) and len(value) < 20_000:
            a -= 4 if text[max(0, a - 4):a] == "vec!" else 0
            put.append((a, b, quoted(value, text[a:b])))
            if not sep:
                items.append((a, value))

    lists = [(m.start(), m.end(), [said(s) for s in _LIT.findall(m.group())]) for m in _LIST.finditer(text)]
    lists += [(m.start(), m.end(), (m.group(1) or m.group(2)).split()) for m in _WORDS.finditer(text)]
    for a, b, values in lists:
        after = _AFTER.match(text, b)
        if after:
            if after.group("how") == "concat" and after.group("sep") is not None or js and after.group("how") == "concat":
                continue  # [..].concat(more) makes a longer list
            sep = said(after.group("sep")) if after.group("sep") else "," if js and "(" in after.group() else ""
            join(a, after.end(), values, sep, bool(after.group("back")))
            continue
        before = _JOINS_BEFORE.search(text, max(0, a - 160), a)
        if before:
            closing = b
            sep = before.group("sep") or before.group("py")
            if before.group("go") or "table" in before.group() or "Enum" in before.group():
                more = re.compile(rf"\s{{0,40}}(?:,\s{{0,40}}({_L})\s{{0,40}},?\s{{0,40}})?\)").match(text, b)
                if not more:
                    continue
                sep, closing = more.group(1), more.end()
            elif before.group().rstrip().endswith(("(", ",")) or sep or "new" in before.group():
                more = re.compile(r"\s{0,40}\)").match(text, b)
                closing = more.end() if more else b
            join(before.start(), closing, values, said(sep) if sep else "")
            continue
        named = _NAMED.search(text, max(0, a - 160), a)
        if named:
            keep(named.group(1), values)
    for m in _SH_LIST.finditer(text) if "=(" in text else ():
        keep(m.group(1), [said(s) if s[:1] in "\"'" else s for s in _SH_ITEM.findall(m.group(2))])
    if not names:
        return
    for m in _USED.finditer(text):
        kind = m.lastgroup if m.lastgroup and len(m.lastgroup) == 1 else next(k for k in "abcdefghi" if m.group(k))
        name = m.group(kind)
        if name in names and name not in twice:
            sep = m.group(kind + "s") if kind in "abcdf" else None
            join(m.start(), m.end(), names[name], said(sep) if sep else "" if kind != "g" or re.search(r"\bIFS=(?:''|\"\")?(?=[\s;]|$)", text) else " ")
    for m in _USED_METHOD.finditer(text):
        after = _AFTER.match(text, m.end()) if m.group(1) in names and m.group(1) not in twice else None
        if after and not (after.group("how") == "concat" and (js or after.group("sep") is not None)):
            join(m.start(), after.end(), names[m.group(1)], said(after.group("sep")) if after.group("sep") else "," if js and "(" in after.group() else "", bool(after.group("back")))


_held: tuple = ("", ({}, {}))


def _constants(text: str) -> tuple[dict[str, str], dict[str, tuple[str, int]]]:
    """Names that hold one literal for good, and names that are put together with += : what they end up as, and from where on."""
    global _held
    held = _held  # asked for by several steps, of the same text
    if held[0] is not text:
        held = _held = (text, _find_constants(text))
    return held[1]


def _find_constants(text: str) -> tuple[dict[str, str], dict[str, tuple[str, int]]]:
    sets: dict[str, list[tuple[int, str]]] = {}
    for m in _SET.finditer(text):
        sets.setdefault(m.group(1), []).append((m.end(), m.group(2)))
    first = {m.start(2): m for m in _CONST.finditer(text)}
    alone, grown = {}, {}
    for name, places in sets.items():
        if len(places) > 60:
            continue
        values = []
        for at, how in places:
            at += len(text[at:at + 24]) - len(text[at:at + 24].lstrip(" \t"))
            m = _LIT.match(text, at)
            end = m.end() if m else 0
            if not m or not re.match(r"[^\S\n]{0,20}(?:[;,\n)}]|$|//|#)", text[end:end + 24]):
                break
            values.append((said(m.group()), how, end))
        if len(values) != len(places):
            continue
        if len(values) == 1 and values[0][1] in ("=", ":=", "<-"):
            alone[name] = values[0][0]
        elif len(values) > 1 and values[0][1] in ("=", ":=") and all(how in ("+=", ".=", "..=", "<<", "&=") for _, how, _ in values[1:]):
            grown[name] = ("".join(v for v, _, _ in values), values[-1][2])
    return (alone if first else {}), grown


def _added_up(text: str, low: str, put: list, items: list, picked: bool = False) -> None:
    operator = next((op for ext, op in _OPERATORS.items() if low.endswith(ext)), r"\+")
    alone, grown = _constants(text)
    chain = _CHAINS.get(operator) or _CHAINS.setdefault(operator, re.compile(rf"{_PART}(?:\s{{0,99}}{operator}(?![=+])\s{{0,99}}{_PART}){{1,400}}"))
    part = _PARTS_OF
    if alone or picked or re.search(r"\b(?:chr|Chr|ChrW|CHR|fromCharCode|string\.char|nr2char)\s?\(|\[char\]", text):
        for m in chain.finditer(text):
            value, known, coded = "", True, False
            for p in part.finditer(m.group()):
                word = p.group()
                if p.group(1):
                    value += said(p.group(1), low.endswith(".lua"))
                elif p.group(2):
                    value += _numbers(p.group(2)[p.group(2).find("(") + 1:] if "(" in p.group(2) else p.group(2)[6:])
                    coded = True
                elif word.lstrip("$@") in alone:
                    value += alone[word.lstrip("$@")]
                else:
                    known = False
                    break
            if known and _readable(value):
                put.append((m.start(), m.end(), quoted(value, m.group())))
                if coded:
                    items.append((m.start(), value))
    for m in (*_FORMATS.finditer(text), *(_FORMATTED.finditer(text) if ".format" in text or "%" in text or "-f" in text else ())):
        shape, values = said(m.group(1)), []
        for p in part.finditer(m.group(2)):
            word = p.group().lstrip("$@")
            values.append(said(p.group(1)) if p.group(1) else alone.get(word))
        if values and None not in values and (value := _filled(shape, values)):
            put.append((m.start(), m.end(), quoted(value, m.group())))
    for m in _SPREAD.finditer(text) if ".format" in text or "%" in text or "-f" in text else ():
        name = m.group(2) or m.group(3) or m.group(4)
        if (values := _list_of(text, name)) and (value := _filled(said(m.group(1)), values)):
            put.append((m.start(), m.end(), quoted(value, m.group())))
    for name, (value, since) in grown.items():
        if _readable(value):
            for m in re.compile(rf"(?<=[(,\[=+\s])[$@]?{re.escape(name)}(?=\s?[),\];]|\s?$)", re.M).finditer(text, since):
                put.append((m.start(), m.end(), quoted(value)))
            items.append((since, value))


_FORMATTED = lazy(rf"({_L})\s?(?:\.format\(|%\s?\(|-f\s?\(?)\s?((?:{_L}|[$@]?{_N})(?:\s{{0,20}},\s{{0,20}}(?:{_L}|[$@]?{_N})){{0,60}})(?=\s?[),;|\n]|\s?$)")
_SPREAD = lazy(rf"({_L})\s?(?:\.format\(\s?\*({_N})\s?\)|%\s?({_N})(?![\w.(\[])|-f\s?\$({_N})(?![\w.(\[]))")


def _filled(shape: str, values: list[str]) -> str:
    """The text with each place filled, by its number where it has one: "{1}{0}"."""
    places = _PLACE.findall(shape)
    if not places or not any(p[1:-1].isdigit() for p in places) and len(places) != len(values):
        return ""
    given, out, last = iter(values), [], 0
    for m in _PLACE.finditer(shape):
        at = m.group()[1:-1]
        value = (values[int(at)] if int(at) < len(values) else None) if at.isdigit() else next(given, None)
        if value is None:
            return ""
        out += [shape[last:m.start()], value]
        last = m.end()
    value = "".join(out) + shape[last:]
    return value if _readable(value) else ""


def _list_of(text: str, name: str) -> list[str]:
    """The literals in the one list or tuple that has this name."""
    found = re.findall(rf"(?m)(?<![\w.$@])\$?{re.escape(name)}\s?=\s?@?([\[(]?\s{{0,40}}{_L}(?:\s{{0,40}},\s{{0,40}}{_L}){{1,400}})", text[:400_000])
    return [said(s) for s in _LIT.findall(found[0])] if len(found) == 1 else []


_CHAINS: dict[str, re.Pattern] = {}
_PARTS_OF = lazy(rf"({_L})|({_CODE})|[$@]?{_N}")


def _turned(text: str, put: list, items: list) -> None:
    for m in _BACKWARDS.finditer(text) if "rev" in text or "Rev" in text or "-1" in text else ():
        value = said(m.group(1) or m.group(2))[::-1]
        if len(value) > 3 and _readable(value):
            put.append((m.start(), m.end(), quoted(value, m.group())))
            items.append((m.start(), value))
    for m in _TAKEN_OUT.finditer(text) if "eplace" in text or "gsub" in text or ".delete(" in text else ():
        if m.group(7):
            whole, old, new = said(m.group(7)), said(m.group(5)), said(m.group(6))
        else:
            whole, new = said(m.group(1)), said(m.group(4)) if m.group(4) else ""
            old = said(m.group(3)) if m.group(3) else ""
            if not old:
                inner = m.group(2)
                try:
                    value = re.sub(inner if re.fullmatch(r"\[[^\[\]]{1,28}\]", inner) else re.escape(inner), lambda _, n=new: n, whole)
                except re.error:
                    continue
                put.append((m.start(), m.end(), quoted(value, m.group())))
                items.append((m.start(), value))
                continue
        if old and _readable(whole):
            value = whole.replace(old, new)
            put.append((m.start(), m.end(), quoted(value, m.group())))
            items.append((m.start(), value))


_MAYBE = lazy(r"[\"'`]\s{0,20},\s{0,20}(?:\b[bru]{1,2}|@)?[\"'`]|%w[\[({<]|\bqw\b|=\(|\+=|\.=|\.\.=|[\w\"'`)]\s?(?:\+|\.\.|<>|&)\s?[\w\"'`(]|\b(?:chr|Chr|ChrW|char)\s?\(|\[char\]|\brev|\bReverse|eplace|gsub|format!|printf|\.format"
              r"|[$#]?\{\w{1,80}\}[$#]?\{\w|\$[A-Za-z_]\w{0,80}\$[A-Za-z_]|[$#]\{\w{1,80}\}[A-Za-z]|[A-Za-z][$#]\{\w{1,80}\}|\\\(\w{1,80}\)\\\(")
LONGEST = 600_000


LETTERS = "picks letter by letter out of a list"


def chosen(text: str, path: str) -> list[tuple[int, str, str]]:
    """What a line spells that takes at least six letters out of a list by number: nobody writes a word like that to be read."""
    if len(text) > LONGEST or not re.search(r"\[\s?\d{1,4}\s?\][^\n]{0,20}\[\s?\d", text):
        return []
    after = _picked(text, path.lower())
    if after == text or after.count("\n") != text.count("\n"):
        return []
    return [(at, value, LETTERS) for at, value in _chosen(text, after)]


_BY_NAME = lazy(rf"(?:(?<![\w.$@])|(?<=\.\.))[$@]?\{{?({_N})\s?(?:\[\s?[$@]?[A-Za-z_]\w{{0,30}}\s?(?:[-+]\s?\d{{1,3}}\s?)?\]|\.\s?(?:charAt|at|get|chars\(\)\.nth)\(\s?[A-Za-z_]\w{{0,30}}\s?\))")
_RUN_OF_NUMBERS = lazy(r"(?<![\w.])\d{1,3}(?:[\s,]{1,4}\d{1,3}){5,2000}(?![\w.])")
_CODED_RUN = lazy(r"(?<![\w.])(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})(?:\s{0,4},\s{0,40}(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})){9,4000}(?![\w.])")
_MAKES_LETTERS = lazy(r"fromCharCode|fromCodePoint|\b(?:chr|Chr|char|rune|byte|bytes|bytearray|from_u32|nr2char|toChar|CHR|u8|pack)\b")
_GIVEN_AWAY = lazy(rb"https?://[\w-]|/bin/(?:ba|z)?sh|\b(?:curl|wget|powershell|certutil|osascript) |\.ssh/|\.aws/|child_process|Invoke-| \| ?(?:ba|z)?sh\b")


def _tables(text: str) -> list[list[str]]:
    """Lists of single letters, and texts, that code looks into with a number it holds in a variable: t[i], alphabet.charAt(n)."""
    named = {m.group(1) for m, _ in zip(_BY_NAME.finditer(text), range(5000), strict=False)}
    if not named:
        return []
    out: dict[str, list[str]] = {}
    for m, _ in zip(_LIST.finditer(text), range(3000), strict=False):
        before = _NAMED.search(text, max(0, m.start() - 160), m.start())
        if before and before.group(1) in named:
            out[before.group(1)] = [said(s) for s in _LIT.findall(m.group())]
    for m, _ in zip(_WORDS.finditer(text), range(3000), strict=False):
        before = _NAMED.search(text, max(0, m.start() - 160), m.start())
        if before and before.group(1) in named:
            out[before.group(1)] = (m.group(1) or m.group(2)).split()
    for m in _SH_LIST.finditer(text) if "=(" in text else ():
        if m.group(1) in named:
            out[m.group(1)] = [said(s) if s[:1] in "\"'" else s for s in _SH_ITEM.findall(m.group(2))]
    for name, value in _constants(text)[0].items() if named - set(out) else ():
        if name in named and len(value) >= 8:
            out[name] = list(value)
    return [t for t in out.values() if len(t) >= 6 and sum(len(x) for x in t) <= 3 * len(t)][:20]


MOVED = "keeps as changed character codes"


def numbered(text: str) -> bool:
    """Whether a text has rows of numbers and something that turns numbers into letters."""
    return bool(_RUN_OF_NUMBERS.search(text) and (_MAKES_LETTERS.search(text) or _BY_NAME.search(text)) or _CODED_RUN.search(text) and _MAKES_LETTERS.search(text))


def by_number(text: str) -> list[tuple[int, str, str]]:
    """Texts that are given as numbers: places in a table of letters (pick(21, 22, 23)), or letters moved by a fixed amount or XORed
    with one byte ([100, 118].map((n) => String.fromCharCode(n - 1)))."""
    if len(text) > LONGEST:
        return []
    out: list[tuple[int, str, str]] = []
    runs = [m for m, _ in zip(_RUN_OF_NUMBERS.finditer(text), range(400), strict=False)] if "[" in text or "(" in text else []
    for table in _tables(text) if runs else ():
        for m in runs:
            numbers = [int(n) for n in re.findall(r"\d+", m.group())]
            for less in (0, 1):
                if all(0 <= n - less < len(table) for n in numbers) and any(b - a != 1 for a, b in zip(numbers, numbers[1:], strict=False)):
                    value = "".join(table[n - less] for n in numbers)
                    if _readable(value) and (_SOUNDS_LIKE_IT.search(value) or re.search(r"[a-z]{2}[^\n]{0,40} [^\n]{0,40}[a-z/~-]", value) and len(set(value)) > 5):
                        cut = text[m.start() - 1:m.start()] in ("'", '"', "`") and ".split" in text[m.end():m.end() + 9]  # "21,22,23".split(",")
                        out.append((m.start() - 2 if cut else m.start(), value, LETTERS))
                        break
    if _MAKES_LETTERS.search(text):
        for m, _ in zip(_CODED_RUN.finditer(text), range(60), strict=False):
            try:
                raw = bytes(int(n, 0) if n[:2].lower() == "0x" else int(n) for n in re.findall(r"0[xX][0-9a-fA-F]+|\d+", m.group()))
            except ValueError:  # a number above 255
                continue
            found = next((new for change in _changes() if _GIVEN_AWAY.search(new := raw.translate(change)) and _is_text(new)), None)
            if found:
                out.append((m.start(), found.decode("latin-1"), MOVED))
    return out


def _is_text(value: bytes) -> bool:
    """Whether the whole says something. In a long table of other data ("type" moved by three is "w|sh") a word comes about by chance."""
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in value) >= 0.95 * len(value)


_CHANGES: list[bytes] = []


def _changes() -> list[bytes]:
    if not _CHANGES:
        _CHANGES.extend(bytes((c + k) % 256 for c in range(256)) for k in (*range(1, 48), *range(-47, 0)))
        _CHANGES.extend(bytes(c ^ k for c in range(256)) for k in range(1, 256))
    return _CHANGES


def _chosen(before: str, after: str) -> list[tuple[int, str]]:
    out, at = [], 0
    for old, new in zip(before.split("\n"), after.split("\n"), strict=False):
        numbers = [int(m.group("a") or m.group("b")) for m in _INDEXED.finditer(old)] if old != new and len(old) < 20_000 else []
        if len(numbers) >= 6 and any(b - a != 1 for a, b in zip(numbers, numbers[1:], strict=False)):  # a[0] + a[1] + a[2] hides nothing
            for run in re.findall(rf"{_L}(?:\s?(?:\+|\.{{1,2}}|&|<>|\|\||,)?\s?{_L}){{5,2000}}", new):
                pieces = [said(s) for s in _LIT.findall(run)]
                value = "".join(pieces)
                if len(value) > 5 and len(value) <= 3 * len(pieces) and _readable(value) and len(set(value)) > 3:
                    out.append((at, value))
        at += len(old) + 1
    return out


_WOVEN = lazy(rf"(?P<open>[$#]?\{{|\\\(|\$\()\s?(?:(?P<said>{_L})|\$?(?P<name>{_N}))\s?(?P<close>[}})])|(?<![\\$])\$(?P<bare>{_N})")
_WEAVES = lazy(r"(?:\b[rRbB]?[fF][rRbB]?|\$@?|@\$|\b(?:format|print|println|write|writeln|panic)!\s?\(\s?(?:\w{1,20}\s?,\s?)?)[\"']")
_BARE_NAMES = (".kt", ".kts", ".groovy", ".gradle", ".dart", ".scala", ".sc", ".php", ".phtml", ".inc", ".pl", ".pm", ".ps1", ".psm1", ".jl", ".nim")


def _unwoven(text: str, low: str, items: list) -> str:
    """Pieces put into a text where they are used: `${"cu"}rl`, f"{'cu'}rl", "#{'cu'}rl" and "\\("cu")rl" all say curl."""
    out, last, lines, alone = [], 0, [], None
    for m, _ in zip(_WOVEN.finditer(text), range(20_000), strict=False):
        name = m.group("name") or m.group("bare")
        if name:
            alone = _constants(text)[0] if alone is None else alone
            if name not in alone:
                continue
        opened, line = m.group("open") or "", max(text.rfind("\n", 0, m.start()) + 1, m.start() - 2000)
        if not opened:
            if low.endswith(_BARE_NAMES) and text.count('"', line, m.start()) % 2 and '"' not in alone[name] and _readable(alone[name]) and m.start() >= last:
                out += [text[last:m.start()], alone[name]]
                last = m.end()
                lines += [line] if not lines or lines[-1] < line else []
            continue
        if (opened[-1] == "(") != (m.group("close") == ")") or opened == "$(" and not low.endswith((".ps1", ".psm1", ".psd1")) \
                or opened == "{" and not low.endswith((".php", ".phtml", ".inc")) and not _WEAVES.search(text, line, m.start()):
            continue
        value = alone[name] if name else said(m.group("said"))
        if not value or not _readable(value) or "\n" in value or m.start() < last:
            continue
        out += [text[last:m.start()], value]
        last = m.end()
        if not lines or lines[-1] < line:
            lines.append(line)
    if not out:
        return text
    whole = "".join(out) + text[last:]
    before, after = text.split("\n"), whole.split("\n")
    for at in lines[:200]:
        n = text.count("\n", 0, at) if len(lines) < 200 else -1
        if 0 <= n < len(after) and _SOUNDS_LIKE_IT.search(after[n]) and not _SOUNDS_LIKE_IT.search(before[n]):
            m = _SOUNDS_LIKE_IT.search(after[n])
            items.append((at, after[n][max(0, m.start() - 20):m.start() + 200].strip()))
    return whole


def cut_up(text: str) -> bool:
    return len(text) <= LONGEST and bool(_MAYBE.search(text))


@lru_cache(maxsize=4)  # the rules ask twice: for the text, and for what was hidden in it
def put_together(text: str, path: str) -> tuple[str, list[tuple[int, str]]]:
    """The text with what it puts together at run time spelled out, and (position, value) of each piece of text that was cut up."""
    if len(text) > LONGEST:
        return text, []
    low = path.lower()
    js = low.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts", ".vue", ".svelte"))
    items: list[tuple[int, str]] = []
    whole = text
    text = _picked(text, low)
    for m, _ in zip(_NUMBERS.finditer(text), range(200), strict=False):  # an address or a command written as the numbers of its letters
        value = _numbers(m.group(1))
        if _readable(value) and _SOUNDS_LIKE_IT.search(value):
            items.append((m.start(), value))
    for step in range(2):  # pieces made of pieces: a = "cu"; parts = [a + "rl", ...]
        put: list[tuple[int, int, str]] = []
        found: list[tuple[int, str]] = []
        if _HINT.search(text):
            _joined_lists(text, js, put, found)
        _added_up(text, low, put, found, text != whole)
        _turned(text, put, found)
        if not put:
            break
        out, last = [], 0
        for a, b, value in sorted(put, key=lambda p: (p[0], -p[1])):
            if a >= last:
                out += [text[last:a], value]
                last = b
        text = "".join(out) + text[last:]
        items += found if not step else []
    return _unwoven(text, low, items), items
