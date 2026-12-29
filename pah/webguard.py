"""A guard for the web app you run: refuses attack requests, stops scanners and password guessing, and reports keys that
leak in responses. Standard library only; everything stays in your process, and it makes no network calls.

    from pah.webguard import ASGI, WSGI
    app.add_middleware(ASGI)                      # FastAPI, Starlette and any other ASGI app
    app.wsgi_app = WSGI(app.wsgi_app)             # Flask; for Django wrap get_wsgi_application()
    ASGI(app, mode="observe")                     # first run: report what it would refuse, refuse nothing

web/pah-webguard.mjs is the same guard for Node.js. Both read pah/data/webguard.json, and tests/webguard_vectors.json
holds the answers both must give.

What it looks at:

  before the app   files an app never serves (/.env, /.git/config, database dumps), attacks in the path, the query, the body,
                   the cookies and the headers (SQL injection, script injection, traversal, commands, JNDI, XXE, templates,
                   SSRF, ...), and addresses that are blocked for the moment
  after the app    what it answered: a run of pages that do not exist means a scan, a run of refused logins means guessing,
                   and a key in the response is a leak

One refused request blocks nobody, unless it asks for a secret file. An address is blocked for ten minutes when it does that,
sends a planted key, keeps attacking or keeps asking for pages that do not exist. Private addresses are never blocked. A
request that a page made a browser send (a picture at /.env in a comment) and one that calls itself a search engine are
judged like any other, but it takes many of them to block the address.

The first 128 KB of a body are judged. A longer one, or one in an encoding that cannot be read, goes to the app with an
"unjudged" event, or is refused with unjudged="refuse". If the guard itself fails, the request goes to the app.
"""
from __future__ import annotations

import binascii
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import threading
import time
import zlib
from collections import OrderedDict, deque
from functools import lru_cache
from pathlib import Path

from .lazyre import lazy

RULES = json.loads((Path(__file__).resolve().parent / "data" / "webguard.json").read_text(encoding="utf-8"))


def _any(patterns: list[str]) -> re.Pattern:
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.A)


_SECRET_FILE, _PRODUCT_PAGE = _any(RULES["secret_files"]), _any(RULES["product_pages"])
_ALL = [(name, lazy(p, re.A), tuple(needs), where, signs) for name, p, needs, where, signs in RULES["attacks"]]
_ALL = [(name, rx.match if rx.pattern[0] == "^" else rx.search, *rest) for name, rx, *rest in _ALL]  # one that begins with "^" is anchored in all its parts
_SIGNS = RULES["signs"]


def _rules(chosen: list[tuple]) -> tuple[list, list, dict]:
    """(these rules, the signs that each of them cannot do without, what _likely has found)."""
    return [a[:3] for a in chosen], [a[4] for a in chosen], {}


def _likely(rules: tuple, text: str) -> list:
    """The rules that can match, by the signs that the text holds. This leaves out most of them before any is tried."""
    held = tuple(map(text.__contains__, _SIGNS))
    if (likely := rules[2].get(held)) is None:
        there = {sign for sign, is_there in zip(_SIGNS, held, strict=True) if is_there}
        if len(rules[2]) > 1000:
            rules[2].clear()
        likely = rules[2][held] = [rule for rule, signs in zip(rules[0], rules[1], strict=True) if all(there.intersection(some) for some in signs)]
    return likely


_ATTACKS, _BODY_ATTACKS = _rules(_ALL), _rules([a for a in _ALL if not a[3]])
_HEADER_ATTACKS = _rules([a for a in _ALL if a[0] in RULES["header_classes"]])
_COOKIE_ATTACKS = _rules([a for a in _ALL if a[0] in RULES["cookie_classes"] and not a[3]])
_XSS = _rules([a for a in _ALL if a[0] == "xss"])
_HEADER_WORDS = [(sign, tuple(words)) for sign, words in RULES["header_words"].items()]
_SCANNER, _CRAWLER = lazy(RULES["scanners"], re.A | re.I), lazy(RULES["crawlers"], re.A | re.I)
_LOGIN = lazy(RULES["login"], re.A)
_KEY, _UPLOAD_NAME = lazy(RULES["keys"], re.A), lazy(RULES["upload_names"], re.A)
_UPLOAD_PROGRAM = lazy(RULES["upload_programs"], re.A)
_SEARCH_FIELD = lazy(RULES["search_fields"], re.A | re.I)
_SECRET_FIELD, _ATTACK_WORD = lazy(RULES["secret_fields"], re.A | re.I), lazy(RULES["attack_words"], re.A)

MAX_VALUE, MAX_BODY = 8192, 131_072  # characters judged at a time; bytes of a body that are read
_OVERLAP, _SUSPECTS = 512, 400       # of two pieces of a long value; values with a hint that are judged one by one
_ENCODED = lazy(r"[^\x20-\x7e]|[%\\&*]|  |0x")  # anything normalize() would change besides letter case
_PLAIN = lazy(r"[\w\-.,:@]*", re.A)
_PLAIN_WORD, _PLAIN_NAME = lazy(RULES["plain_words"], re.A), lazy(RULES["plain_names"], re.A)
_RARE_HEADERS = frozenset(RULES["path_headers"] + RULES["upload_headers"] + RULES["address_headers"])
_SIGN = lazy(r"[^\w\s]", re.A)
_ENTITY = lazy(r"&(?:#x0{0,20}([0-9a-f]{1,6})|#0{0,20}(\d{1,7})|(lt|gt|quot|apos|amp|tab|newline|colon|lpar|rpar|sol|bsol|nbsp|excl|num|equals|grave));?", re.I | re.A)
_NAMED = {"lt": "<", "gt": ">", "quot": '"', "apos": "'", "amp": "&", "tab": " ", "newline": " ", "colon": ":", "lpar": "(", "rpar": ")", "sol": "/", "bsol": "\\",
          "nbsp": " ", "excl": "!", "num": "#", "equals": "=", "grave": "`"}
_UNICODE = lazy(r"(?:%u|\\u)([0-9a-f]{4})|\\x([0-9a-f]{2})|\\u\{([0-9a-f]{1,6})\}", re.I | re.A)
_PERCENT = lazy(r"%([0-9a-f]{2})", re.I | re.A)
_LIKE = ({c: "/" for c in "\u2044\u2215\u2216\u29f5\u29f8\uff0f\uff3c\uefc8\uf025"} | {chr(0x2460 + i): str(i + 1) for i in range(9)} | {"\u24ea": "0"}
         | {"\uff0e": ".", "\u2024": ".", "\u3002": ".", "\uff61": ".", "\uff1c": "<", "\uff1e": ">", "\uff07": "'", "\uff02": '"'})
_LIKE |= {c.encode().decode("latin-1"): as_ for c, as_ in _LIKE.items()}  # the same, read from percent escapes
_LOOKALIKE = lazy("|".join(sorted(_LIKE, key=len, reverse=True)))
# UTF-8 written longer than allowed, an old way to hide "/", "\" and "."
_OVERLONG = lazy(r"%(?:c0|e0%80|f0%80%80|f8%80%80%80|fc%80%80%80%80)%([a-b][0-9a-f]|[2-7][0-9a-f])|%c1%([89a-b][0-9a-f]|[1-7][0-9a-z])", re.I | re.A)
_HEX = lazy(r"0x(2e|2f|5c)", re.I)
_BLANK = " \t\r\n\f\v"
_COMMENT = lazy(r"/\*{1,3}!?\d{0,6}([^*]{0,200})\*{1,3}/")
_LINES = lazy(r"[^\S\r\n]+|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\xa0]+", re.A)
_BREAKS = lazy(r"[\r\n]{2,}")
_WHITE = lazy(r"\s+", re.A)
_LINE_COMMENT = lazy(r"(?:--|#)[^\n]*\n")
_SQL_WORD = lazy(r"\b(?:select|union|sleep|drop|insert|delete|update|having|benchmark|waitfor)\b", re.A)
_SPLIT_WORD = lazy(r"\b(?:or|and|document|window|self|top|parent|alert|eval|exec|system|assert|passthru|gz\w{4,10}|replace)\b", re.A)  # what a comment is put behind
_NUMBER_HOST = lazy(r"(?:[/\\@:]|^)((?:0x[0-9a-f]{1,8}|\d{1,11})(?:\.(?:0x[0-9a-f]{1,8}|\d{1,11})){0,3})\.?(?=[:/\\?#]|$)", re.A)
_METADATA = {int(ipaddress.ip_address(a)) for a in RULES["metadata"]}


def _overlong(m: re.Match) -> str:
    if m.group(1):
        return chr(int(m.group(1), 16) & 0x7F if int(m.group(1), 16) >= 0xA0 else int(m.group(1), 16))
    return "\\" if m.group(2)[:1] in "189" else "/"


def _char(code: int) -> str:
    return chr(code) if 0 < code < 0x110000 and not 0xD800 <= code < 0xE000 else ""


def _decoded(s: str) -> str:
    """Percent and Unicode escapes (up to three layers), HTML entities and overlong UTF-8 read as the characters they mean."""
    if not _ENCODED.search(s):
        return s
    for _ in range(3):
        before = s
        if "%" in s:
            s = _OVERLONG.sub(_overlong, s)
        if "%" in s or "\\" in s:
            s = _UNICODE.sub(lambda m: _char(int(m.group(1) or m.group(2) or m.group(3), 16)), s)
            s = _PERCENT.sub(lambda m: chr(int(m.group(1), 16)), s)
        if "&" in s:
            s = _ENTITY.sub(lambda m: _NAMED[m.group(3).lower()] if m.group(3) else _char(int(m.group(1), 16) if m.group(1) else int(m.group(2))), s)
        if s == before:
            break
    if "0x" in s or "0X" in s:
        s = _HEX.sub(lambda m: chr(int(m.group(1), 16)), s)
    return s if s.isascii() else _LOOKALIKE.sub(lambda m: _LIKE[m.group()], s)


def normalize(value: str) -> str:
    """One spelling for the many an attack can have: decoded, comments opened, one blank for a run of white space, lower case."""
    s = _decoded(value)
    if "/*" in s:
        s = _COMMENT.sub(r" \1 ", s)
    return _BREAKS.sub("\n", _LINES.sub(" ", s.replace("\x00", ""))).lower()


def _uncommented(s: str) -> str:
    """Decoded text as SQL reads it: comments and line breaks are white space, except /*! ... */, which MySQL runs."""
    out, at = [], 0
    while (start := s.find("/*", at)) >= 0 and (end := s.find("*/", start + 2)) >= 0:
        out += [s[at:start], " " + s[start + 3:end].lstrip("0123456789") + " " if s[start + 2:start + 3] == "!" else " "]
        at = end + 2
    head, last, tail = ("".join(out) + s[at:]).rpartition("\n")
    return _WHITE.sub(" ", _LINE_COMMENT.sub(" ", head + last) + tail).lower()


def _to_metadata(text: str) -> bool:
    """Does an address in the text, however its numbers are written, lead to the service that hands out a cloud machine's keys?"""
    for m in _NUMBER_HOST.finditer(text):
        try:
            parts = [int(p, 16) if p[:2] == "0x" else int(p, 8) if p[0] == "0" and len(p) > 1 else int(p) for p in m.group(1).split(".")]
        except ValueError:
            continue
        *head, last = parts
        if all(p < 256 for p in head) and last < 256 ** (4 - len(head)) and sum(p << 8 * (3 - i) for i, p in enumerate(head)) + last in _METADATA:
            return True
    return False


def _plain(value: str) -> bool:
    if value.isalnum() and len(value) < 10:
        return True
    return bool(_PLAIN.fullmatch(value)) and not (_PLAIN_WORD.search(low := value.lower()) or "." in low and _PLAIN_NAME.search(low))


def _broken(rules: list, text: str, skip: tuple) -> str | None:
    """The first rule that the text breaks."""
    for name, find, needs in rules:
        if skip and name in skip:
            continue
        for word in needs:
            if word in text:
                break
        else:
            if needs:
                continue
        if find(text):
            return name
    return None


def _judged(value: str, rules, first: bool, last: bool, skip: tuple = ()) -> str | None:
    text = normalize(value)
    if not first:  # a piece from the middle: its edges are not where the value begins or ends
        text = "\x01" + text
    if not last:
        text += "\x01"
    if found := _broken(_likely(rules, text), text, skip):
        return found
    if rules is not _HEADER_ATTACKS and ("*" in value or "%2" in value or "\n" in text and ("--" in text or "#" in text)):
        if _SQL_WORD.search(text):
            again = ("sqli",)
        else:
            again = ("sqli", "xss", "command", "code") if "/*" in _decoded(value) and _SPLIT_WORD.search(text) else ()
        if again:
            text = _uncommented(_decoded(value))
            if found := _broken([r for r in _likely(rules, text) if r[0] in again], text, skip):
                return found
    return "ssrf" if rules is not _COOKIE_ATTACKS and _to_metadata(text) else None


def attack_in(value: str, rules=_ATTACKS, skip: tuple = ()) -> str | None:
    """The class of attack a value holds, or None. Classes in `skip` are left out."""
    if _plain(value):
        return None
    if len(value) <= MAX_VALUE:
        return _judged(value, rules, True, True, skip)
    for at in range(0, len(value) - _OVERLAP, MAX_VALUE - _OVERLAP):
        if found := _judged(value[at:at + MAX_VALUE], rules, at == 0, at + MAX_VALUE >= len(value), skip):
            return found
    return None


def _noise(value: str) -> bool:
    """Long random characters, such as the encrypted reports of bot detectors, hold every short pattern sooner or later."""
    return len(value) > 300 and 5 * len(_SIGN.findall(value)) > len(value)


_GRAVE_PATH = lazy(RULES["grave_paths"], re.A)
_TEXT_AFTER = lazy(r"[ \t\"'`)>\]},;][^\n]{0,40}[a-z]", re.A)
_PLAYER = lazy(RULES["players"], re.A | re.I)


def _told_about(value: str) -> bool:
    """A log line or a line of code that mentions a path: `open() "/etc/nginx/a.conf" failed`. More words follow it, so no app that opens
    the whole value finds a file there."""
    if value.count(" ") < 3 or _GRAVE_PATH.search(text := normalize(value)):
        return False
    for line in text.split("\n"):
        last = max(line.rfind("../"), line.rfind("..\\"), line.rfind("etc/"), line.rfind("etc\\"))
        if last >= 0 and not _TEXT_AFTER.search(line, last + 3):
            return False
    return True


def _found(value: str, rules, quiet: bool, skip: tuple = ()) -> tuple[str | None, bool]:
    """(the class of attack, whether one was let pass because of the field it stands in). quiet: a password, a token or a whole text, where
    quotes and signs mean little. What is let pass does not hide what else the value holds."""
    text, let = value, False
    if rules is _BODY_ATTACKS and "rame" in value:
        text = _PLAYER.sub(" ", value)  # a video in a page somebody writes
    while found := attack_in(text, rules, skip):
        if found in ("sqli", "command", "template") and (quiet or _noise(value)) and not _ATTACK_WORD.search(normalize(value)):
            let = let or quiet
        elif found != "traversal" or rules is not _BODY_ATTACKS or not _told_about(value):
            return found, False
        skip += (found,)
    return None, let


_NAMES = ("code",)  # left out where people may write the name of a class or a function: a search box, a text, a path


def _file_name(value: str) -> str | None:
    """What is wrong with the name of an uploaded file."""
    said = normalize(value)
    return "traversal" if _UPLOAD_NAME.search(said) else "upload" if _UPLOAD_PROGRAM.search(said) else None


@lru_cache(4096)
def _agent(user_agent: str) -> tuple[bool, bool]:
    """(a scanning tool, a search engine or link preview), by what it calls itself."""
    return bool(_SCANNER.search(user_agent)), bool(_CRAWLER.search(user_agent))


@lru_cache(4096)
def _cookie_attack(cookie: str) -> str | None:
    """Cookies hold the tokens and JSON of many programs, so a match must come with a word people attack with."""
    for part in cookie.split(";"):
        name, _, value = part.partition("=")
        for said in (name.strip(_BLANK), value.strip(_BLANK).strip('"')):
            found = attack_in(said, _COOKIE_ATTACKS)
            if found and (found not in ("sqli", "command") or _ATTACK_WORD.search(normalize(said))):
                return found
    return "xss" if ("<" in cookie or "%3" in cookie) and "<script" in normalize(cookie) else None


# -------------------------------------------------------------------------------------------------- what a request holds

_ORDINARY_PATH = lazy(r"(?:/[\w\-~@+,=$!*]+(?:\.[\w\-~@+,=$!*]+)*)*/?", re.A)
_ORIGIN = lazy(r"[a-z][a-z0-9+.-]{0,20}://[^/\\?#]*", re.I | re.A)


def resolve(path: str) -> tuple[str, bool]:
    """(the path as a server would look it up, in lower case; does it climb out of the root?)."""
    if _ORDINARY_PATH.fullmatch(path):
        return path.rstrip("/").lower() or "/", False
    m = _ORIGIN.match(path)
    text = re.split(r"[?#]", normalize(path[m.end():] if m else path).replace("\\", "/"), maxsplit=1)[0]
    out, climbs = [], False
    for part in text.split("/"):
        part = part.partition(";")[0].partition("::$")[0].strip(_BLANK)
        if part == "..":
            climbs |= not out
            del out[-1:]
        elif part not in ("", "."):
            out.append(part.rstrip(". ") or part)
    return "/" + "/".join(out), climbs


# in place of a field's name: the value is itself a name, the name of an uploaded file, or a whole body of no known form
KEY, FILE, TEXT = "\x00key", "\x00file", "\x00text"
_STRING = lazy(r"""\"((?:[^\"\\]+|\\.)*)(?:\"|\\?\Z)(\s{0,50}:)?|'((?:[^'\\]+|\\.)*)(?:'|\\?\Z)(\s{0,50}:)?""", re.S)
_ESCAPE = lazy(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S | re.A)
_ESCAPED = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_JSON_REST = lazy(r"[\s{}\[\]:,\d.eE+\-truefalsnINity]*", re.A)
_FETCHES = lazy(r"<!entity\s{1,50}(?:%\s{1,50})?[^\s<>]{1,80}\s{1,50}(?:system|public)\b[^>]{0,300}|<!doctype\s{1,50}[^\s<>\[]{1,80}\s{1,50}system\b[^>]{0,300}", re.I | re.A)
_FORM = lazy(r"[\w.\[\]%+$-]{1,80}=", re.A)
_HALF_A_NAME = lazy(r"[\w.\[\]%+$-]{0,80}", re.A)
_XML = lazy(r"=[ \t\r\n]{0,5}(?:\"([^\"<]+)\"|'([^'<]+)')|>([^<>]+)(?=<)|<!\[CDATA\[((?:[^\]]|\](?!\]>))+)")
_BOUNDARY = lazy(r"boundary=\"?([^\";,\r\n]{1,200})", re.I)
# A part that every server takes for a file: a name, a file name that is not empty, and nothing that programs read in different ways
_VALUE = r"=(?:\"(?:[^\"\\\r\n]|\\(?!\")){0,1000}\"|[^;\"\\\s]{1,1000})"
_OTHERS = r"(?:[ \t]{0,20};[ \t]{0,20}(?!filename=)[\w*-]{1,40}" + _VALUE + "){0,8}"
_UPLOAD = lazy(r"content-disposition[ \t]{0,20}:[ \t]{0,20}[\w-]{1,40}" + _OTHERS + r"[ \t]{0,20};[ \t]{0,20}filename(?!=\"\")" + _VALUE + _OTHERS + r"[ \t]{0,20};?\r?$", re.I | re.A)
_PART_NAME = lazy(r";[ \t]{0,20}(filename|name)\*?[ \t]{0,20}=[ \t]{0,20}(?:\"((?:[^\"\\\r\n]|\\.)*)\"|([^;\"\r\n]*))", re.I)
_STREAMS = lazy(r"(?:image|audio|video|font)/|text/event-stream|application/(?:octet-stream|grpc|(?:x-)?ndjson|jsonl|(?:x-)?protobuf|zip|gzip|pdf|wasm|x-tar|vnd\.(?:apache|ms-|openxml))", re.I)
_OTHER_CHARSET = lazy(r"charset=\"?(?:utf-?7|ibm|cp(?:037|424|500|875|1026|1140)|x?-?ebcdic|iso-2022|hz-)", re.I)
_ACCOUNT = lazy(rb"(?:^|[&{,\s\"])(?:user(?:_?name|_?id)?|e-?mail|login|account|phone|id|identifier)\"?\s{0,5}[=:]\s{0,5}\"?([^\"&,}\s]{1,100})", re.I)


def _unescaped(text: str) -> str:
    return _ESCAPE.sub(lambda m: _char(int(m.group(1), 16)) if m.group(1) else _ESCAPED.get(m.group(2), m.group(2)), text) if "\\" in text else text


def _strings(text: str):
    """The keys and strings of JSON, also when it is cut off, repeats a key or is not quite JSON."""
    key = ""
    for m in _STRING.finditer(text):
        s, is_key = _unescaped(m.group(1) if m.group(1) is not None else m.group(3) or ""), m.group(2) or m.group(4)
        if is_key:
            yield KEY, s
            if key == "constructor" and s == "prototype":
                yield KEY, "constructor.prototype"
            key = s
        else:
            yield key, s
            key = ""
    if "{{" in text or not _JSON_REST.fullmatch(_STRING.sub(" ", text)):
        yield "", text


def _xml(text: str):
    """The values of the attributes and the texts between the tags of XML, and the whole."""
    yield TEXT, text
    for m in _XML.finditer(text):
        yield "", m.group(m.lastindex).strip(_BLANK)


def _pairs(text: str):
    """Names and values of a query string or form body, still encoded (normalize decodes them)."""
    for part in text.split("&"):
        name, _, value = part.partition("=")
        if name:
            yield KEY, name.replace("+", " ")
        if value:
            value = value.replace("+", " ")
            if value[:3].lower() in ("%7b", "%5b") or value[0] in "{[":
                yield from _strings(_PERCENT.sub(lambda m: chr(int(m.group(1), 16)), value))
            else:
                yield name, value


def _dispositions(head: str) -> list[str]:
    """The Content-Disposition lines of a part. Servers read the names from there and nowhere else."""
    return [line for line in head.split("\n") if line[:19].lower() == "content-disposition" and line[19:].lstrip(" \t")[:1] == ":"]


def _parts(text: str, content_type: str):
    """The names, file names and text fields of a multipart body."""
    m = _BOUNDARY.search(content_type)
    pieces = ("\n" + text).split("\n--" + m.group(1).strip(_BLANK)) if m else []
    if len(pieces) < 2:
        yield "", text
    for piece in pieces[1:]:
        if piece.startswith("--"):
            continue
        head, blank, value = piece.partition("\r\n\r\n")
        if not blank:
            head, blank, value = piece.partition("\n\n")
        field, given = "", _dispositions(head)
        for p in _PART_NAME.finditer(head):
            said = p.group(2) if p.group(2) is not None else p.group(3).strip(_BLANK)
            if p.group(1).lower() == "filename":
                yield FILE, said
            else:
                field = said
                yield KEY, said
        is_file = bool(given) and all([_UPLOAD.match(line) for line in given])  # anything less clear may be a text field to the app
        if not blank:
            yield "", piece
        elif not is_file:
            value = value.rstrip("\r\n")
            yield from _strings(value) if value[:1] in ("{", "[") else _xml(value) if value[:5] == "<?xml" else [(field, value)]


def body_values(body: bytes, content_type: str):
    """(field name, text) for the text values of a request body. The content type is only a hint: the app may not read it."""
    kind = content_type.partition(";")[0].strip(_BLANK).lower()
    text = body[:MAX_BODY].replace(b"\x00", b"").decode("latin-1") if b"\x00" in body[:4] or body[:2] in (b"\xff\xfe", b"\xfe\xff") else body[:MAX_BODY].decode("utf-8", "replace")
    start = text.lstrip(" \t\r\n\ufeff\xff\xfe")[:1]
    if body[:4] == b"\xac\xed\x00\x05":  # a Java object, whatever the header calls it
        yield TEXT, '"aced0005"'
    elif kind.startswith("multipart/"):
        yield from _parts(text, content_type)
    elif kind == "application/x-www-form-urlencoded":
        yield from _pairs(text)
    elif start and start in "{[\"":
        yield from _strings(text)
    elif not kind or _STREAMS.match(kind):
        if _FORM.match(text.lstrip(_BLANK)):
            yield from _pairs(text)
        elif start == "<" and (m := _FETCHES.search(text)):  # XML that loads something; the rest of a picture or a file is its own
            yield TEXT, m.group()
        elif text[:5] == "rO0AB":
            yield TEXT, text[:200]
    elif "\ufffd" not in text[:2000]:
        yield from _xml(text) if start == "<" and "xml" in kind else [(TEXT, text)]
        if kind == "text/plain" and _FORM.match(text.lstrip(_BLANK)):
            yield from _pairs(text)


def _inflated(body: bytes, encoding: str) -> bytes | None:
    """The first MAX_BODY bytes (and one) of a compressed body, or None when it cannot be read here."""
    for wbits in {"gzip": (31,), "x-gzip": (31,), "deflate": (15, -15)}.get(encoding.strip(_BLANK).lower(), ()):
        out, rest = b"", body
        try:
            while rest and len(out) <= MAX_BODY:  # gzip files can stand one after another
                part = zlib.decompressobj(wbits)
                out += part.decompress(rest, MAX_BODY + 1 - len(out))
                rest = part.unused_data if part.eof and wbits == 31 else b""
            return out
        except zlib.error:
            if out:
                return out
    return None


class Request:
    """What the guard needs to know about a request. Header names may be written either way; path and query are as sent."""
    __slots__ = ("method", "path", "query", "headers", "peer", "body", "from_body", "unjudged", "slot", "_resolved")

    def __init__(self, method: str, path: str, query: str = "", headers: dict | None = None, peer: str = "", body: bytes = b"", cut: bool = False):
        self.method, self.path, self.query, self.headers = method.upper(), path or "/", query, headers or {}
        if self.headers and not "".join(self.headers).islower():
            self.headers = {k.lower(): v for k, v in self.headers.items()}
        self.peer, self.body, self.from_body, self.slot, self._resolved = peer, body, False, None, None  # from_body: judge() refused it for its body
        self.unjudged = "length" if cut else ""  # why a part of the body was not judged

    @property
    def resolved(self) -> tuple[str, bool]:
        if self._resolved is None:
            self._resolved = resolve(self.path)
        return self._resolved


class Decision:
    __slots__ = ("status", "rule", "address", "decoy")

    def __init__(self, status: int, rule: str, address: str = "", decoy: bytes = b""):
        self.status, self.rule, self.address, self.decoy = status, rule, address, decoy


_LEAKS = [(name, lazy(p.encode(), re.A)) for name, p in RULES["leaks"]]
_LEAK_HINT = lazy(rb"sk-|sk_live_|rk_live_|AKIA|ASIA|gh[pousr]_|github_pat_|xox[abprs]-|npm_|hf_|PRIVATE KEY|://[^\s/\"'<>]{1,60}:")
_TEXT_TYPE = lazy(r"text/|json|javascript|xml", re.I)


def leaks(chunk: bytes) -> list[tuple[str, int, int]]:
    """(what, start, end) of every key in a piece of a response. The names are what the event says; a key itself is never logged."""
    if not _LEAK_HINT.search(chunk):
        return []
    return [(name, m.start(), m.end()) for name, rx in _LEAKS for m in rx.finditer(chunk)]


_SPECIAL = [ipaddress.ip_network(n) for n in RULES["special_networks"]]
_NAT64, _6TO4 = ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("2002::/16")


class Guard:
    """The decisions, without any web framework. before() may refuse a request; after() learns from the app's answer.

    mode         "block", or "observe": the same decisions, reported and not acted on
    proxies      how many proxies of your own stand in front (each adds one entry to X-Forwarded-For). With 0 the address is
                 the one that connected; a private one is never blocked. More than there are lets visitors choose their address
    allow        paths to leave alone, with all below them, such as a webhook that posts raw HTML. Secret files stay refused
                 unless the entry names the file itself
    text         paths whose bodies are free text or code, such as a chat with an AI, or that answer while the body still
                 comes in: those bodies are not read
    addresses    addresses or networks that are never blocked, such as your office
    on_event     called with a dict for everything the guard notices; the default logs a line to "pah.webguard"
    store        a file for the blocks, shared by all workers on this machine (SQLite); default: in memory. Counts stay with
                 each worker, so with four workers a scan is stopped after at most four times as many requests
    canary       a secret of yours: /.env and the like are answered with a made-up file whose key gives the caller away when it
                 comes back. Without it they are answered with 404
    unjudged     "report" or "refuse" a body that is longer than MAX_BODY or in an encoding that cannot be read here
    """

    BLOCK_SECONDS = 600
    WINDOW = 60
    MISSES = 20          # different pages that do not exist, in one window
    PRODUCT_MISSES = 3   # of them pages of software this app is not
    ATTACKS = 3          # refused requests in one window; one refused for its body counts a third, since people paste code
    EXCUSED = 60         # refused requests in one window that a page or a search engine may have made; of missing pages ten times that
    LOGINS = 10          # refused logins of one account in five minutes; five times that for all accounts together
    LOGIN_WINDOW = 300
    MAX_ADDRESSES = 20_000
    MAX_ACCOUNTS = 50_000  # names tried at a login page, of all addresses together; about 25 MB

    def __init__(self, *, mode: str = "block", proxies: int = 0, allow=(), text=(), addresses=(), on_event=None, store: str | os.PathLike | None = None,
                 canary: str | None = None, check_bodies: bool = True, leak_mode: str = "report", unjudged: str = "report", clock=time.monotonic):
        if mode not in ("block", "observe") or leak_mode not in ("report", "mask", "off") or unjudged not in ("report", "refuse"):
            raise ValueError("mode is 'block' or 'observe'; leak_mode is 'report', 'mask' or 'off'; unjudged is 'report' or 'refuse'")
        self.allow, self.text = ([p.lower().rstrip("/") for p in ([given] if isinstance(given, str) else given)] for given in (allow, text))
        self.mode, self.proxies, self.check_bodies, self.leak_mode, self.unjudged = mode, proxies, check_bodies, leak_mode, unjudged
        self.networks = [ipaddress.ip_network(a, strict=False) for a in addresses]
        self.on_event = on_event or self._log
        self.clock, self.store = clock, Shared(store) if store else None
        self._canary = canary.encode() if canary else None
        if self._canary:  # the made-up file looks different for every secret, so nobody can recognise it
            pick = hashlib.sha256(b"pah-names|" + self._canary).digest()
            self._names = [n[pick[i] % len(n)] for i, n in enumerate((("APP_ENV", "NODE_ENV", "ENVIRONMENT", "STAGE"), ("API_TOKEN", "SERVICE_KEY", "INTERNAL_API_KEY", "ADMIN_TOKEN", "BACKEND_SECRET"),
                                                                      ("app", "svc", "api", "int", "key", "srv"), ("live", "prod", "main", "prd"), ("DEBUG=false", "LOG_LEVEL=info", "TZ=UTC", "PORT=8080")))]
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, dict] = OrderedDict()
        self._accounts = 0  # names of accounts remembered for all addresses together
        self._known: dict[str, tuple[str, bool]] = {}
        self._told: set[str] = set()

    @staticmethod
    def _log(event: dict) -> None:
        logging.getLogger("pah.webguard").warning("%s", json.dumps(event, ensure_ascii=True))

    # ------------------------------------------------------------------------------------------------- addresses

    def address(self, req: Request) -> tuple[str, bool]:
        """(address, may it be blocked). IPv6 clients are taken by their /64, which one customer usually holds."""
        raw, hops = req.peer, []
        if "x-forwarded-for" in req.headers:
            hops = [h.strip(_BLANK) for h in req.headers["x-forwarded-for"][-1024:].split(",") if h.strip(_BLANK)]
            if self.proxies and len(hops) >= self.proxies:
                raw = hops[-self.proxies]
        known = self._judged(raw)
        if not known[1]:
            if raw and not known[0]:
                self._once("setup", "address not understood")
            elif not self.proxies and "x-forwarded-for" in req.headers:
                self._once("setup", "behind a proxy, but proxies is 0: nobody can be blocked")
        elif hops and not self.proxies:
            # Somebody's proxy with a public address (a CDN) that nobody told this guard about, or a visitor who writes the header.
            # Blocking the address alone would lock out everybody who comes through that proxy, for one request of one of them.
            self._once("setup", "requests carry x-forwarded-for, but proxies is 0: if a CDN or a proxy of yours stands in front, set proxies")
            return f"{known[0]} for {self._judged(hops[-1])[0] or 'nobody'}", True
        return known

    def _judged(self, raw: str) -> tuple[str, bool]:
        known = self._known.get(raw)
        if known is None:
            known = self._judge_address(raw)
            if len(self._known) > self.MAX_ADDRESSES:
                self._known.clear()
            self._known[raw] = known
        return known

    def _judge_address(self, raw: str) -> tuple[str, bool]:
        text = raw.strip(_BLANK)
        if text[:1] == "[":
            text = text[1:].partition("]")[0]
        elif text.count(":") == 1:
            text = text.partition(":")[0]
        try:
            ip = ipaddress.ip_address(text.split("%")[0])
        except ValueError:
            return "", False
        if ip.version == 6:
            if ip.ipv4_mapped or ip in _NAT64:
                ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            elif ip in _6TO4:
                ip = ipaddress.IPv4Address(int(ip) >> 80 & 0xFFFFFFFF)
        blockable = not any(ip.version == n.version and ip in n for n in (*_SPECIAL, *self.networks))
        return (str(ip) if ip.version == 4 else str(ipaddress.ip_network((ip, 64), strict=False))), blockable

    def _state(self, address: str) -> dict:
        state = self._seen.get(address)
        if state is None:
            state = self._seen[address] = {"until": 0.0, "misses": deque(maxlen=self.MISSES), "hits": deque(maxlen=3 * self.ATTACKS), "excused": [0.0, 0, 0], "logins": OrderedDict()}
            if len(self._seen) > self.MAX_ADDRESSES:
                self._forget(self._oldest(address))
        else:
            self._seen.move_to_end(address)
        now = state["at"] = self.clock()
        for _ in range(2):  # the longest unseen stand first; two for each one that comes keeps the list as short as the traffic
            old = next(iter(self._seen))
            if old == address or self._seen[old]["until"] > now or now - self._seen[old]["at"] <= self.LOGIN_WINDOW:
                break
            self._forget(old)
        return state

    def _forget(self, address: str) -> None:
        state = self._seen.pop(address, None)
        self._accounts -= len(state["logins"]) if state else 0

    def _oldest(self, new: str) -> str:
        """The address to forget: the one not seen for longest, but rather one that is not blocked right now."""
        now, first = self.clock(), None
        for n, (address, state) in enumerate(self._seen.items()):
            first = first or address
            if n >= 50:
                break
            if state["until"] <= now and address != new:
                return address
        return first or new

    def blocked(self, address: str) -> bool:
        if self.store and (left := self.store.left(address)) is not None:
            return left > 0
        state = self._seen.get(address)
        return bool(state and state["until"] > self.clock())

    def block(self, address: str, why: str, seconds: int | None = None) -> None:
        seconds = seconds or self.BLOCK_SECONDS
        with self._lock:
            self._state(address)["until"] = self.clock() + seconds
        if self.store:
            self.store.block(address, seconds)
        self._event("blocked", why, address)

    def unblock(self, address: str) -> None:
        with self._lock:
            self._forget(address)
        if self.store:
            self.store.block(address, 0)

    # ------------------------------------------------------------------------------------------------- judging

    def _event(self, kind: str, rule: str, address: str, req: Request | None = None) -> None:
        event = {"event": kind, "rule": rule, "address": address, "mode": self.mode}
        if req is not None:
            event.update(method=req.method, path=req.path[:200])  # the query may hold personal data, so it is left out
        try:
            self.on_event(event)
        except Exception:  # noqa: BLE001 - a broken callback must not break the app
            logging.getLogger("pah.webguard").exception("on_event failed")

    def _once(self, kind: str, rule: str, req: Request | None = None) -> None:
        key = f"{kind} {rule} {req.resolved[0][:200] if req else ''}"
        if key not in self._told and len(self._told) < 1000:
            self._told.add(key)
            self._event(kind, rule, "", req)

    @staticmethod
    def _by_a_page(req: Request) -> bool:
        """Could a page or a message have made a browser send this (a picture, a link, a script), whoever is in front of it?"""
        return "sec-fetch-site" in req.headers or bool(req.headers.get("referer") or req.headers.get("origin"))

    def _values(self, req: Request):
        """(rules, field, value) of everything in the query and the body that is judged like text."""
        if req.query:
            for name, value in _pairs(req.query):
                yield _ATTACKS, name, value
        if req.body and self.reads_body(req):
            body, encoding = req.body, req.headers.get("content-encoding", "").strip().lower()
            if encoding not in ("", "identity"):
                body = _inflated(body, encoding) or b""
                req.unjudged = req.unjudged or ("length" if len(body) > MAX_BODY else "" if body else "encoding")
            if _OTHER_CHARSET.search(req.headers.get("content-type", "")):
                req.unjudged = "encoding"
            for name, value in body_values(body, req.headers.get("content-type", "")):
                yield _BODY_ATTACKS, name, value

    def reads_body(self, req: Request) -> bool:
        return self.check_bodies and not (self.text and _under(self.text, req.resolved[0]))

    def judge(self, req: Request) -> str | None:
        """The rule a request breaks by itself, whoever sent it."""
        path, climbs = req.resolved
        raw, headers = req.path, req.headers
        rare = not _RARE_HEADERS.isdisjoint(headers)
        if _SECRET_FILE.search(path) and path not in self.allow:
            return "secret-file"
        if climbs:
            return "traversal"
        for name in RULES["path_headers"] if rare else ():
            if value := headers.get(name):
                other, out = resolve(value)
                if _SECRET_FILE.search(other) and other not in self.allow:
                    return "secret-file"
                if found := "traversal" if out else attack_in(value):
                    return found
                if other != path and not self.proxies:  # nobody in front of this server could have set it
                    return "path-override"
        if "%" in raw or ".." in raw or not _PLAIN.fullmatch(raw.replace("/", "")):
            if found := attack_in(raw, _ATTACKS, _NAMES):
                return found
        for name in RULES["upload_headers"] if rare else ():
            if (value := headers.get(name)) and (found := _file_name(value)):
                return found
        if _agent(headers.get("user-agent", "")[:300])[0]:
            return "scanner"
        seen, late = {}, []  # value -> what its field made the guard overlook: 0 nothing, 1 names of classes and functions, 2 an attack
        for rules, name, value in self._values(req):
            quiet = name == TEXT or name != KEY and bool(_SECRET_FIELD.search(name))
            if name == KEY and _KEY.match(value):
                found = "nosql"
            elif name == FILE and (found := _file_name(value)):
                pass
            elif _plain(value) or value in seen and (quiet or seen[value] < 1 + bool(_SEARCH_FIELD.match(name))):
                continue
            elif len(seen) >= _SUSPECTS and value not in seen:  # a great many: the rest is judged together, so that no request takes long
                late.append(value)
                continue
            else:
                left = _NAMES if quiet or _SEARCH_FIELD.match(name) else ()
                found, let = _found(value, rules, quiet, left)
                seen[value] = 2 if let else len(left)
            if found:
                req.from_body = rules is _BODY_ATTACKS
                return found
        if late and (found := attack_in("\n".join(late), _BODY_ATTACKS, _NAMES)):
            req.from_body = bool(req.body)
            return found
        if req.query and ("<" in req.query or "%3c" in req.query or "%3C" in req.query) and attack_in(req.query.replace("+", " "), _XSS):
            return "xss"
        if (cookie := headers.get("cookie")) and (found := _cookie_attack(cookie)):
            return found
        for name in RULES["address_headers"] if rare else ():
            if (value := headers.get(name)) and (found := attack_in(value)):
                return found
        joined = "\n".join(headers.values())
        if any([word in joined for sign, words in _HEADER_WORDS if sign in joined for word in words]):
            for name, value in headers.items():
                if found := attack_in(value, _HEADER_ATTACKS):
                    return found
                if "<script" in value.lower() and name in ("referer", "user-agent", "x-forwarded-host"):
                    return "xss"
        return None

    def before(self, req: Request) -> Decision | None:
        """A decision to refuse the request, or None. In observe mode it reports and returns None."""
        if self.allow and _under(self.allow, req.resolved[0]) and not req.resolved[1] and (req.resolved[0] in self.allow or not _SECRET_FILE.search(req.resolved[0])):
            return None
        address, blockable = self.address(req)
        decision = None
        if address and self.mode == "block" and self.blocked(address):
            decision = Decision(403, "address", address)
        elif self._canary and (used := self._replayed(req)):
            decision = Decision(403, "canary", address)
            if blockable and used[1]:
                self.block(address, f"used the made-up key given to {used[0]}")
            else:
                self._event("refused", "canary", address, req)
        elif rule := self.judge(req):
            decision = Decision(404 if rule == "secret-file" else 403, rule, address)
            self._event("refused", rule, address, req)
            if blockable and self._enough(address, req, rule):
                self.block(address, rule)
            if rule == "secret-file" and self._canary:
                decision.status, decision.decoy = 200, self._decoy(address)
        elif req.unjudged and self.unjudged == "refuse":
            decision = Decision(413, "unjudged", address)
            self._event("refused", "unjudged", address, req)
        elif blockable and req.method == "POST" and _LOGIN.search(req.resolved[0]) and self._guessing(address, req):
            decision = Decision(429, "login", address)
        elif blockable and (keys := self._basic(req)) and not self._reserve(address, keys, None, self.LOGINS):
            decision = Decision(429, "login", address)
            self._event("refused", "login", address, req)
        elif req.unjudged:
            self._once("unjudged", req.unjudged, req)
        return decision if self.mode == "block" else None

    def _enough(self, address: str, req: Request, rule: str) -> bool:
        """Has this address been refused often enough to block it? One request that a page may have made is not enough."""
        now, excused = self.clock(), self._by_a_page(req) or _agent(req.headers.get("user-agent", "")[:300])[1]
        with self._lock:
            state = self._state(address)
            if excused:
                return self._excused(state, now, 1) > self.EXCUSED
            state["hits"].append((now, 1 if req.from_body else 3))
            return rule in ("secret-file", "scanner") or sum(weight for at, weight in state["hits"] if now - at <= self.WINDOW) >= 3 * self.ATTACKS

    def _excused(self, state: dict, now: float, kind: int) -> int:
        count = state["excused"]
        if now - count[0] > self.WINDOW:
            count[:] = [now, 0, 0]
        count[kind] += 1
        return count[kind]

    def after(self, req: Request, status: int, headers: dict | None = None) -> None:
        """Learn from the app's answer."""
        if req.slot:
            self._login_answered(req, status, headers or {})
        address, blockable = self.address(req)
        if not blockable:
            return
        now, path = self.clock(), req.resolved[0]
        if status == 404:
            site, made_for = req.headers.get("sec-fetch-site", "none"), req.headers.get("sec-fetch-dest", "document")
            product = site == "none" and bool(_PRODUCT_PAGE.search(path))
            if len(path) > 60:
                path = hashlib.sha256(path.encode("utf-8", "replace")).hexdigest()[:16]
            with self._lock:
                state = self._state(address)
                if made_for != "document" and site != "none" or site == "cross-site" or _agent(req.headers.get("user-agent", "")[:300])[1]:
                    scan = self._excused(state, now, 2) > 10 * self.EXCUSED
                else:
                    misses = state["misses"]
                    if not any(p == path for _, p, _ in misses):
                        misses.append((now, path, product))
                    recent = [m for m in misses if now - m[0] <= self.WINDOW]
                    scan = len(recent) >= self.MISSES or sum(m[2] for m in recent) >= self.PRODUCT_MISSES
            if scan:
                self.block(address, "scan")
        elif status == 401 and (keys := self._basic(req)):
            self._reserve(address, keys, now, self.LOGINS)

    # ------------------------------------------------------------------------------------------------- logins

    def _reserve(self, address: str, keys: list[str], now: float | None, limit: int) -> bool:
        """Take one of the tries for each key; False when one has none left. Without a time, only look."""
        if now is None and address not in self._seen:
            return True
        with self._lock:
            logins = self._state(address)["logins"]
            if now is None:
                return not any(key in logins and len(logins[key]) >= most and self.clock() - logins[key][-most] <= self.LOGIN_WINDOW for key, most in zip(keys, (limit, 5 * limit), strict=False))
            tries = []
            for key, most in zip(keys, (limit, 5 * limit), strict=False):
                if key not in logins:
                    logins[key] = []  # a list: a deque takes 600 bytes for its first entry
                    self._accounts += 1
                    if len(logins) > 200:
                        logins.popitem(last=False)
                        self._accounts -= 1
                tries.append((logins[key], most))
            if any(len(t) >= most and now - t[-most] <= self.LOGIN_WINDOW for t, most in tries):
                return False
            for t, most in tries:
                t.append(now)
                del t[:-most]
            for state in self._seen.values() if self._accounts > self.MAX_ACCOUNTS else ():  # from the address not seen for longest
                if state["logins"] is not logins:
                    self._accounts -= len(state["logins"])
                    state["logins"].clear()
                if self._accounts <= 0.9 * self.MAX_ACCOUNTS:
                    break
        return True

    @staticmethod
    def _basic(req: Request) -> list[str]:
        """The account a request logs in to with HTTP Basic, whatever page it asks for."""
        kind, _, sent = req.headers.get("authorization", "")[:500].partition(" ")
        if kind.lower() != "basic":
            return []
        return ["basic " + hashlib.sha256(_base64(sent).partition(b":")[0]).hexdigest()[:16], "basic all"]

    def _guessing(self, address: str, req: Request) -> bool:
        """A login is counted when it comes in, so that many sent at once do not slip through, and given back when it works."""
        body, now = req.body[:4096], self.clock()
        m = _ACCOUNT.search(body)
        # what another site makes a browser send has tries of its own, so it cannot use up the visitor's
        cross = "cross " if req.headers.get("sec-fetch-site") == "cross-site" else ""
        keys = [cross + (hashlib.sha256(m.group(1).lower()).hexdigest()[:16] if m else ""), cross + "all"]
        if self._reserve(address, keys, now, self.LOGINS):
            req.slot = (address, keys, now)
            return False
        self._event("refused", "login", address, req)
        return True

    def _login_answered(self, req: Request, status: int, headers: dict) -> None:
        kind = headers.get("content-type", "").lower()
        to = resolve(headers.get("location", "").partition("?")[0])[0] if 300 <= status < 400 else ""
        failed = status in (400, 401, 403, 409, 422, 423, 429) or (status == 200 and "html" in kind and "set-cookie" not in headers) or bool(to) and to == req.resolved[0]
        if not failed:
            address, keys, at = req.slot
            with self._lock:
                logins = self._state(address)["logins"]
                for key in keys:
                    if at in logins.get(key, ()):
                        logins[key].remove(at)
        req.slot = None

    # ------------------------------------------------------------------------------------------------- made-up keys

    def _mark(self, nonce: str) -> str:
        return nonce + hmac.new(self._canary or b"", b"pah-canary|" + nonce.encode(), hashlib.sha256).hexdigest()[:24]

    def _decoy(self, address: str) -> bytes:
        env, name, one, two, line = self._names
        return f"{env}=production\n{line}\n{name}={one}_{two}_{self._mark(hashlib.sha256(address.encode()).hexdigest()[:8])}\n".encode()

    def _replayed(self, req: Request) -> tuple[str, bool] | None:
        """(who was given the made-up key in this request, does it stand where no page can make a browser put it?)."""
        prefix = f"{self._names[2]}_{self._names[3]}_"
        sent = [(v, k in ("authorization", "x-api-key")) for k, v in req.headers.items()] + [(req.path, False), (req.query, False), (req.body.decode("latin-1") if req.body else "", False)]
        if (basic := req.headers.get("authorization", "")[:500])[:6].lower() == "basic ":
            sent.append((_base64(basic[6:]).decode("latin-1"), True))
        for value, sure in sent:
            if "%" in value:
                value = _PERCENT.sub(lambda m: chr(int(m.group(1), 16)), value)
            for m in re.finditer(prefix + "([0-9a-f]{8})[0-9a-f]{24}", value) if prefix in value else ():
                if hmac.compare_digest(self._mark(m.group(1)), m.group()[len(prefix):]):
                    return m.group(1), sure
        return None

    # ------------------------------------------------------------------------------------------------- responses

    def checks_response(self, headers: dict) -> bool:
        kind = headers.get("content-type", "")
        return self.leak_mode != "off" and not headers.get("content-encoding") and (not kind or bool(_TEXT_TYPE.search(kind))) and not headers.get("content-disposition", "").startswith("attachment")

    def response(self, req: Request, body: bytes) -> bytes:
        """Report keys in a whole response body, and hide them when leak_mode is "mask"."""
        return Answer(self, req, {}).feed(body, last=True)


class Answer:
    """The body of one response, piece by piece. Keys are hidden at the same length, so Content-Length stays right."""

    def __init__(self, guard: Guard, req: Request, headers: dict):
        self.guard, self.req, self.held, self.told = guard, req, b"", set()
        self.checks = guard.checks_response(headers)
        self.masks = guard.leak_mode == "mask" and guard.mode == "block"
        self.waits = self.masks and "event-stream" not in headers.get("content-type", "")

    def feed(self, piece: bytes, last: bool = False) -> bytes:
        if not self.checks:
            return piece
        body = self.held + piece
        found = leaks(body)
        for name in sorted({f[0] for f in found} - self.told):
            self.told.add(name)
            self.guard._event("leak", name, "", self.req)
        if not self.masks:
            self.held = b"" if last else body[-300:]
            return piece
        out = bytearray(body)
        for _, start, end in found:
            out[start + 4:end] = b"*" * (end - start - 4)
        keep = 0 if last or not self.waits else self._unfinished(body)
        self.held = body[len(body) - keep:]
        return bytes(out[:len(body) - keep])

    @staticmethod
    def _unfinished(body: bytes) -> int:
        """How many bytes at the end may be the beginning of a key that goes on in the next piece."""
        at = body.rfind(b"-----BEGIN", -8200)
        if at >= 0 and b"-----END" not in body[at:]:
            return len(body) - at
        tail = body[-300:]
        return len(tail) - 1 - max(tail.rfind(c) for c in (b" ", b"\n", b"\t", b'"', b"'", b"<", b">", b",", b"{", b"}"))


def _base64(text: str) -> bytes:
    try:
        return binascii.a2b_base64(text.strip(_BLANK) + "===")
    except ValueError:
        return b""


def _under(folders: list[str], path: str) -> bool:
    return any(path == f or path.startswith(f + "/") for f in folders)


class Shared:
    """Blocks in a SQLite file, so every worker on the machine refuses an address that one of them blocked. Memory takes over
    while the file cannot be used."""

    def __init__(self, path: str | os.PathLike):
        import sqlite3

        self._local, self._path, self._sqlite = threading.local(), str(path), sqlite3
        self._cache: dict[str, tuple[float, float]] = {}  # address: (when it was read, blocked until)
        self._waiting: list[tuple[str, float]] = []
        self._cleaned = self._failed = -100.0
        self._run("SELECT 1 FROM blocked LIMIT 1")  # says at the start that the file cannot be used

    def _db(self):
        db = getattr(self._local, "db", None)
        if db is None:
            db = self._local.db = self._sqlite.connect(self._path, timeout=0.1, isolation_level=None)  # the app waits meanwhile
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS blocked (address TEXT PRIMARY KEY, until REAL) WITHOUT ROWID")
        return db

    def _run(self, sql: str, values: tuple = ()) -> list | None:
        try:
            return self._db().execute(sql, values).fetchall()
        except self._sqlite.Error as e:
            db, self._local.db = getattr(self._local, "db", None), None
            if db is not None:
                db.close()  # opened anew the next time: somebody may have put another file in its place by then, and on Windows nobody can while it is open
            if time.monotonic() - self._failed > 60:
                logging.getLogger("pah.webguard").error("the shared block list cannot be used right now (%s); blocks stay in this worker", e)
            self._failed = time.monotonic()
            return None

    def _write(self) -> None:
        waiting, self._waiting = self._waiting, []
        for n, (address, until) in enumerate(waiting):
            if self._run("INSERT INTO blocked VALUES (?, ?) ON CONFLICT(address) DO UPDATE SET until = excluded.until", (address, until)) is None:
                self._waiting += waiting[n:][-1000:]  # tried again with a later request
                break

    def block(self, address: str, seconds: float) -> None:
        until = time.time() + seconds if seconds else 0.0
        self._waiting.append((address, until))
        self._write()
        self._cache[address] = (time.monotonic(), until)

    def left(self, address: str) -> float | None:
        """Seconds this address stays blocked, or None when the file cannot be read."""
        now, clock = time.time(), time.monotonic()
        read, until = self._cache.get(address, (-100.0, 0.0))
        if clock - read > 1:  # other workers' blocks arrive within a second
            if clock - self._failed < 1:
                return None  # it did not work a moment ago, and no visitor should wait for it again
            if self._waiting:
                self._write()
            rows = self._run("SELECT until FROM blocked WHERE address = ?", (address,))
            if rows is None:
                return None
            until = rows[0][0] if rows and rows[0][0] < now + 30 * 86400 else 0.0  # later than that: the clock was wrong
            if len(self._cache) > 10_000:
                self._cache.clear()
            self._cache[address] = (clock, until)
            if clock - self._cleaned > 600:
                self._cleaned = clock
                self._run("DELETE FROM blocked WHERE until < ?", (now - 60,))
        return until - now


# ------------------------------------------------------------------------------------------------------- middleware

REFUSAL = {403: b"Forbidden\n", 404: b"Not found\n", 413: b"This request cannot be checked.\n", 429: b"Too many attempts. Try again later.\n"}
_REASONS = {200: "OK", 403: "Forbidden", 404: "Not Found", 413: "Content Too Large", 429: "Too Many Requests"}


def _failed(what: str) -> None:
    logging.getLogger("pah.webguard").exception("%s not checked", what)  # never take the app down with the guard


class WSGI:
    """Flask, Django (get_wsgi_application()), Bottle and any other WSGI app."""

    def __init__(self, app, guard: Guard | None = None, **options):
        self.app, self.guard = app, guard or Guard(**options)

    def __call__(self, environ, start_response):
        try:
            req = self._request(environ)
            decision = self.guard.before(req)
        except Exception:  # noqa: BLE001
            _failed("request")
            return self.app(environ, start_response)
        if decision:
            body = decision.decoy or REFUSAL[decision.status]
            start_response(f"{decision.status} {_REASONS[decision.status]}", [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body))), ("Cache-Control", "no-store")])
            return [] if req.method == "HEAD" else [body]
        if self.guard.leak_mode == "mask":
            environ.pop("HTTP_ACCEPT_ENCODING", None)  # a key cannot be hidden in a compressed answer
        answer: list[Answer] = []
        files, wrapper = [], environ.get("wsgi.file_wrapper")
        if wrapper is not None:  # what it returns must reach the server as it is
            def wrap(*args):
                files.append(wrapper(*args))
                return files[-1]
            environ["wsgi.file_wrapper"] = wrap

        def started(status, headers, exc_info=None):
            named = {k.lower(): v for k, v in headers}
            answer[:] = [Answer(self.guard, req, named)]
            try:
                self.guard.after(req, int(status[:3]), named)
            except Exception:  # noqa: BLE001
                _failed("answer")
            write = start_response(status, headers, exc_info) if exc_info else start_response(status, headers)
            return lambda data: write(answer[0].feed(data, last=True))

        body = self.app(environ, started)
        if body is None or any(body is f for f in files):
            return [] if body is None else body
        return (_Sized if hasattr(body, "__len__") else _Checked)(body, answer)

    def _request(self, environ) -> Request:
        headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
        headers["content-type"] = environ.get("CONTENT_TYPE") or ""
        path = environ.get("RAW_URI") or environ.get("REQUEST_URI") or ""  # as sent, where the server passes it on
        path = path.partition("?")[0] if path else (environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")) or "/"
        req = Request(environ.get("REQUEST_METHOD", "GET"), path, environ.get("QUERY_STRING", ""), headers, environ.get("REMOTE_ADDR", ""))
        stream = environ.get("wsgi.input")
        length = int(environ.get("CONTENT_LENGTH") or 0)
        whole = bool(environ.get("wsgi.input_terminated"))  # the server ends the stream itself, so a length may be missing
        if stream is not None and self.guard.reads_body(req) and (length > 0 or whole and not environ.get("CONTENT_LENGTH")):
            want, parts, size = min(length, MAX_BODY) if length else MAX_BODY, [], 0
            while size < want and (part := stream.read(want - size)):  # a stream may give less than asked for
                parts.append(part)
                size += len(part)
            req.body = b"".join(parts)
            req.unjudged = "length" if size == MAX_BODY and length != MAX_BODY else ""
            environ["wsgi.input"] = _Joined(req.body, stream, length - size if length else None)
        return req


class _Joined:
    """The part of a body that was read, followed by the rest of the stream: at most `left` bytes, or up to its end."""

    def __init__(self, head: bytes, rest, left: int | None):
        import io

        self._head, self._rest, self._left = io.BytesIO(head), rest, left

    def _more(self, read, size: int) -> bytes:
        if self._left is not None:
            size = self._left if size < 0 else min(size, self._left)
        out = read(size) if size else b""
        if self._left is not None:
            self._left -= len(out)
        return out

    def read(self, size: int = -1) -> bytes:
        size = -1 if size is None else size
        out = self._head.read(size)
        while size < 0 or len(out) < size:
            more = self._more(self._rest.read, size - len(out) if size >= 0 else -1)
            if not more:
                break
            out += more
        return out

    def readline(self, size: int = -1) -> bytes:
        size = -1 if size is None else size
        out = self._head.readline(size)
        if not out.endswith(b"\n") and (size < 0 or len(out) < size):
            out += self._more(self._rest.readline, size - len(out) if size >= 0 else -1)
        return out

    def readlines(self, hint: int = -1) -> list[bytes]:
        return list(self)

    def __iter__(self):
        return iter(self.readline, b"")


class _Checked:
    """A response body, checked piece by piece and closed as WSGI asks."""

    def __init__(self, body, answer: list[Answer]):
        self._body, self._answer = body, answer

    def __iter__(self):
        for piece in self._body:
            yield self._answer[0].feed(piece) if self._answer and piece else piece
        if self._answer and self._answer[0].masks and (rest := self._answer[0].feed(b"", last=True)):
            yield rest

    def close(self) -> None:
        if hasattr(self._body, "close"):
            self._body.close()


class _Sized(_Checked):
    """The same for a list: a server takes the length of one that holds a single piece as the Content-Length."""

    def __len__(self) -> int:
        return len(self._body)

    def __iter__(self):
        last = len(self._body) - 1
        for n, piece in enumerate(self._body):
            yield self._answer[0].feed(piece, last=n == last) if self._answer else piece


class ASGI:
    """FastAPI, Starlette, Django (get_asgi_application()), Quart and any other ASGI app."""

    def __init__(self, app, guard: Guard | None = None, **options):
        self.app, self.guard = app, guard or Guard(**options)

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        held: deque[dict] = deque()
        try:
            req = await self._request(scope, receive, held)
            decision = self.guard.before(req)
        except Exception:  # noqa: BLE001
            _failed("request")
            return await self.app(scope, _replay(held, receive), send)
        if decision:
            if scope["type"] == "websocket":
                return await send({"type": "websocket.close", "code": 1008})
            body = decision.decoy or REFUSAL[decision.status]
            await send({"type": "http.response.start", "status": decision.status,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode()), (b"cache-control", b"no-store")]})
            return await send({"type": "http.response.body", "body": b"" if req.method == "HEAD" else body})
        if self.guard.leak_mode == "mask":  # a key cannot be hidden in a compressed answer
            scope = dict(scope, headers=[h for h in scope.get("headers", []) if h[0].lower() != b"accept-encoding"])
        answer = None

        async def checked(message):
            nonlocal answer
            try:
                if message["type"] == "http.response.start":
                    named = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in message.get("headers", [])}
                    answer = Answer(self.guard, req, named)
                    self.guard.after(req, message["status"], named)
                elif answer and answer.checks and message["type"] == "http.response.body":
                    message = dict(message, body=answer.feed(message.get("body", b""), last=not message.get("more_body")))
            except Exception:  # noqa: BLE001
                _failed("answer")
            await send(message)

        await self.app(scope, _replay(held, receive), checked)

    async def _request(self, scope, receive, held: deque) -> Request:
        headers: dict[str, str] = {}
        for k, v in scope.get("headers", []):
            name, value = k.decode("latin-1").lower(), v.decode("latin-1")
            headers[name] = f"{headers[name]}{'; ' if name == 'cookie' else ', '}{value}" if name in headers else value
        raw = scope.get("raw_path")
        path = raw.decode("latin-1").partition("?")[0] if raw else scope.get("path", "/")
        parts, size, more, method, start = [], 0, True, scope.get("method", "GET"), b""
        req = Request(method, path, scope.get("query_string", b"").decode("latin-1"), headers, (scope.get("client") or ("",))[0])
        # Without a length there may still be a body, except in a GET of HTTP/1
        if scope["type"] == "http" and self.guard.reads_body(req) and headers.get("content-length") != "0" and (
                "content-length" in headers or "transfer-encoding" in headers or method not in ("GET", "HEAD") or scope.get("http_version", "1.1")[:1] != "1"):
            stream = bool(_STREAMS.match(headers.get("content-type", "")))
            while more and size < MAX_BODY:
                message = await receive()
                held.append(message)
                parts.append(message.get("body", b""))
                size += len(parts[-1])
                more = message["type"] == "http.request" and bool(message.get("more_body"))
                if stream:
                    start = (start + parts[-1][:400]).lstrip()[:200] if start else parts[-1].lstrip()[:200]
                    judged = _texty(start)
                    stream = judged is None  # known now, and not looked at again: a body can come in thousands of pieces
                    if judged is False:  # not something that is judged, and the app may answer before it ends
                        more = False
            req.body = b"".join(parts)
            req.unjudged = "length" if size > MAX_BODY or size == MAX_BODY and more else ""
        return req


def _texty(start: bytes) -> bool | None:
    """Whether a body that calls itself a picture or a stream begins like something an app would read as data. start: what has come
    without the blanks in front. None: too little to tell, since the first piece can be a single blank or half a name."""
    if start[:1] in (b"{", b"["):
        return True
    text = start.decode("latin-1")
    return True if _FORM.match(text) else None if _HALF_A_NAME.fullmatch(text) else False


def _replay(held: deque, receive):
    async def again():
        return held.popleft() if held else await receive()
    return again
