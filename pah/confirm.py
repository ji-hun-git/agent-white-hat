"""`pah appsec <folder> --confirm http://localhost:3000`: whether what the code shows is open in the app that runs.

Reading code says where a hole should be. This asks the app, the way a visitor would, and says which holes answered. Every verdict is
mechanical: a mark that comes back unescaped, a database error that one quote causes and two quotes do not, an admin address that answers
somebody who is not signed in, a call that arrives at a listener opened for it. No model judges anything.

It is made for the app you are writing, on your own computer:

  * Only this computer. The host has to be localhost or a loopback address, every address its name stands for is checked, the connection is
    made to that address, and a redirect is never followed.
  * Only GET, and only addresses whose code does not write anything. Nothing is posted, changed or deleted. What it could not try it says.
  * Little: at most 300 requests, one after the other, 5 seconds each, 90 seconds in all.
  * It starts nothing. The app has to be running already, started by you, best with made-up data.

"Not shown" means that this one attempt did not show it, not that the code is safe: fix those findings too."""
from __future__ import annotations

import hashlib
import http.client
import http.server
import ipaddress
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

from .addresses import Addresses, Route
from .lang import of_message
from .lazyre import lazy
from .model import shown
from .outline import Row, Section

MOST, SECONDS, EACH, LARGEST = 300, 90.0, 5.0, 2_000_000
CONFIRMED, NOT_SHOWN, NOT_TRIED = "confirmed", "not shown", "not tried"


class NotLocal(ValueError):
    """The address is not on this computer."""


# --------------------------------------------------------------------------------------------- asking, and only this computer

@dataclass
class Answer:
    status: int
    kind: str
    body: str
    to: str = ""


def local(url: str) -> tuple[str, str, int, str]:
    """(scheme, host, port, the address to connect to) of an app on this computer, or NotLocal."""
    p = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
    host = (p.hostname or "").lower()
    if p.scheme not in ("http", "https") or not host or p.username or p.password:
        raise NotLocal("give the address of the running app, such as http://localhost:3000")
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError as err:
        raise NotLocal("the port of that address is not a number") from err
    try:
        ends = [str(ipaddress.ip_address(host))]
    except ValueError:
        if host != "localhost" and not host.endswith(".localhost"):
            raise NotLocal(f"{host} is not this computer: --confirm only asks an app on localhost") from None
        try:
            ends = list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
        except OSError:
            ends = ["127.0.0.1", "::1"]
    if not ends or not all(ipaddress.ip_address(e.split("%")[0]).is_loopback for e in ends):
        raise NotLocal(f"{host} is not this computer: --confirm only asks an app on localhost")
    for end in ends:  # localhost is ::1 for one server and 127.0.0.1 for the next
        try:
            with socket.create_connection((end, port), timeout=EACH):
                return p.scheme, host, port, end
        except OSError:
            continue
    raise ConnectionError(f"nothing answers at {p.scheme}://{host}:{port}: start your app first, then run this again")


class Visitor:
    """Sends GET requests to one app on this computer and counts them."""

    def __init__(self, url: str, headers: dict[str, str] | None = None, clock=time.monotonic) -> None:
        self.scheme, self.host, self.port, self.end = local(url)
        self.headers = dict(headers or {})
        self.sent, self.clock, self.began = 0, clock, clock()

    @property
    def base(self) -> str:
        shown = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{shown}:{self.port}"

    @property
    def spent(self) -> bool:
        return self.sent >= MOST or self.clock() - self.began > SECONDS

    def get(self, path: str, query: dict[str, str] | None = None) -> Answer | None:
        """One GET, or None where there was no answer or no request is left."""
        if self.spent:
            return None
        self.sent += 1
        if query:
            path += "?" + urllib.parse.urlencode(query)
        if self.scheme == "https":
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # a certificate somebody made for their own laptop
            link: http.client.HTTPConnection = http.client.HTTPSConnection(self.end, self.port, timeout=EACH, context=context)
        else:
            link = http.client.HTTPConnection(self.end, self.port, timeout=EACH)
        shown = f"[{self.host}]" if ":" in self.host else self.host
        # EACH is the limit for one wait on the network; an app that sends a byte a second would never reach it.
        late: threading.Timer | None = None
        try:
            link.connect()
            late = threading.Timer(EACH, _hang_up, (link.sock,))
            late.daemon = True
            late.start()
            link.request("GET", path, headers={"Host": f"{shown}:{self.port}", "User-Agent": "agent-white-hat-confirm", "Accept": "text/html,application/json;q=0.9,*/*;q=0.8", **self.headers})
            got = link.getresponse()
            data = got.read(LARGEST)
            return Answer(got.status, (got.getheader("Content-Type") or "").lower(), data.decode("utf-8", "replace"), got.getheader("Location") or "")
        except (OSError, http.client.HTTPException, ValueError):
            return None
        finally:
            if late:
                late.cancel()
            link.close()


def _hang_up(sock: socket.socket) -> None:
    """Ends a request from outside: a reader that waits on the socket gets an error or the end of the data."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class Listener:
    """A server on this computer that only remembers which marks it was asked for."""

    def __enter__(self) -> Listener:
        heard = self.heard = set()

        class Hear(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                heard.add(self.path.strip("/").split("?")[0].split("/")[0])
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")

            do_HEAD = do_POST = do_GET

            def log_message(self, *_) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hear)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.1,), daemon=True).start()
        return self

    def __exit__(self, *_) -> None:
        self.server.shutdown()
        self.server.server_close()


# --------------------------------------------------------------------------------------------- one attempt for each kind of hole

@dataclass
class Tried:
    rule: str
    path: str
    line: int
    verdict: str
    said: str
    asked: str = ""

    def to_dict(self) -> dict:
        return {"rule": self.rule, "path": self.path, "line": self.line, "verdict": self.verdict, "detail": self.said, "request": self.asked}


@dataclass
class Outcome:
    base: str
    sent: int = 0
    tried: list[Tried] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"app": self.base, "requests": self.sent, "results": [t.to_dict() for t in self.tried]}


_DATABASE = lazy(r"(?i)SQLSTATE|syntax error at or near|unterminated quoted string|SQLITE_ERROR|sqlite3\.OperationalError|unrecognized token|near \"[^\"]{0,40}\": syntax error|You have an error in your SQL syntax|ER_PARSE_ERROR|psycopg2?\.errors|PG::SyntaxError|SequelizeDatabaseError|QueryFailedError|ORA-\d{5}|Unclosed quotation mark|MongoServerError|unknown operator")
_SIGN_IN = lazy(r"(?i)type\s*=\s*['\"]?password|\b(?:log|sign)[ -]?in\b|not (?:authenticated|authorized|allowed)|unauthori[sz]ed|forbidden|access denied|로그인|권한이 없")
_SETTINGS = lazy(r"(?m)^[ \t]{0,20}(?:export[ \t]{1,9})?[A-Z][A-Z0-9_]{2,60}[ \t]{0,9}=[ \t]{0,9}\S")


def _same(a: Answer, b: Answer) -> bool:
    """Whether two answers are the same page, whatever number or time stands in them."""
    def plain(x: Answer) -> str:
        return hashlib.sha256(re.sub(r"\b[0-9a-fA-F-]{8,}\b|\d+", "0", x.body).encode()).hexdigest()

    return a.status == b.status and (plain(a) == plain(b))


def _places(route: Route) -> list[tuple[str, str]]:
    """Where a value can be put into a request for this address: ("query", name) or ("path", name)."""
    return [("query", n) for n in route.asks] + [("path", n) for n in route.held]


def _put(visitor: Visitor, route: Route, where: tuple[str, str], value: str) -> tuple[Answer | None, str]:
    kind, name = where
    path = route.at({name: value} if kind == "path" else {})
    query = {name: value} if kind == "query" else None
    return visitor.get(path, query), f"GET {route.path}" + (f"?{name}=…" if query else f" ({name})")


def _turned_away(got: Answer | None, headers: dict) -> str:
    """What to say of an answer that asks for a sign-in; empty where it is none."""
    if got is None or got.status not in (301, 302, 303, 307, 308, 401, 403):
        return ""
    return f"it answered {got.status}" + (" and sent the visitor away" if got.to else "") + ("" if headers else ": run it again with --header and the cookie of an ordinary test user")


def _script(visitor: Visitor, route: Route, _listener, _marks) -> tuple[str, str, str]:
    asked = away = ""
    for where in _places(route)[:6]:
        mark = "pah" + secrets.token_hex(4)
        got, asked = _put(visitor, route, where, f'{mark}<b data-pah="{mark}">')
        if got and "html" in got.kind and f'<b data-pah="{mark}">' in got.body:
            return CONFIRMED, "a tag that was sent comes back as a tag: a script would run", asked
        away = away or _turned_away(got, visitor.headers)
    return NOT_SHOWN, away or "what was sent did not come back as a tag; a value that is stored first and shown later was not tried", asked


# Two conditions that hold and two that do not. Only AND: with OR, a query that writes would change every row. The two of a kind have to be
# answered alike, or it is a search that takes the words for words.
_CONDITIONS = (("1 AND 1=1", "1 AND 2=2", "1 AND 1=2", "1 AND 2=1"), ("1' AND '1' LIKE '1", "1' AND '2' LIKE '2", "1' AND '1' LIKE '2", "1' AND '2' LIKE '1"))


def _query(visitor: Visitor, route: Route, _listener, _marks) -> tuple[str, str, str]:
    asked = away = ""
    for where in _places(route)[:4]:
        plain, asked = _put(visitor, route, where, "1")
        if said := _turned_away(plain, visitor.headers):
            away = away or said
            continue
        one, _ = _put(visitor, route, where, "1'")
        two, _ = _put(visitor, route, where, "1''")
        if not (plain and one and two):
            continue
        if _DATABASE.search(one.body) and not _DATABASE.search(plain.body):
            return CONFIRMED, "one quote in the value makes the database complain: the value is part of the query", asked
        if plain.status < 500 <= one.status and two.status < 500:
            return CONFIRMED, "one quote breaks the query and two quotes mend it: the value is part of the query", asked
        for words in _CONDITIONS:
            got = [_put(visitor, route, where, w)[0] for w in words]
            if all(got) and got[0].status < 400 and _same(got[0], got[1]) and _same(got[2], got[3]) and not _same(got[0], got[2]):
                return CONFIRMED, f"`{words[0]}` and `{words[2]}` are answered differently: the value is part of the query", asked
    return NOT_SHOWN, away or "quotes and conditions in the value changed nothing that could be seen", asked


def _admin(visitor: Visitor, route: Route, _listener, _marks) -> tuple[str, str, str]:
    asked = f"GET {route.path}"
    got = visitor.get(route.at({}))
    nowhere = visitor.get("/pah-" + secrets.token_hex(6))
    if not got:
        return NOT_SHOWN, "no answer", asked
    if said := _turned_away(got, visitor.headers):
        return NOT_SHOWN, said, asked
    if got.status >= 400:
        return NOT_SHOWN, f"it answered {got.status}", asked
    if nowhere and _same(got, nowhere):
        return NOT_SHOWN, "every address answers with this same page: what the page then loads has to be looked at", asked
    if "json" not in got.kind and _SIGN_IN.search(got.body[:200_000]):
        return NOT_SHOWN, "it answered with a page that asks to sign in", asked
    whom = "the visitor whose header was sent along" if visitor.headers else "a visitor who is not signed in"
    return CONFIRMED, f"it answers {whom} with {got.status} and {len(got.body):,} characters", asked


def _address(visitor: Visitor, route: Route, listener: Listener, _marks) -> tuple[str, str, str]:
    asked = away = ""
    for where in _places(route)[:6]:
        mark = "pah" + secrets.token_hex(6)
        got, asked = _put(visitor, route, where, f"http://127.0.0.1:{listener.port}/{mark}")
        for _ in range(5):
            if mark in listener.heard:
                return CONFIRMED, "the app called an address on this computer that only the request named", asked
            time.sleep(0.05)
        away = away or _turned_away(got, visitor.headers)
    return NOT_SHOWN, away or "the app did not call the address it was given", asked


def _file(visitor: Visitor, route: Route, _listener, marks: list[tuple[str, str]]) -> tuple[str, str, str]:
    asked = away = ""
    for where in _places(route)[:3]:
        for name, line in marks[:2]:
            for up in range(1, 7):
                got, asked = _put(visitor, route, where, "../" * up + name)
                if got and got.status == 200 and line in got.body:
                    return CONFIRMED, f"a name with ../ in it brought {name} of the app, which nobody should be able to ask for", asked
                away = away or _turned_away(got, visitor.headers)
                if away:
                    break
    return NOT_SHOWN, away or ("names with ../ in them brought nothing" if marks else "the app has no file at its top that could be told by its content"), asked


_WAYS = {"PAH-W001": _script, "PAH-W003": _admin, "PAH-W012": _query}
_WHY_NOT = {
    "PAH-W002": "it takes two accounts and a record of each: sign in as one user and ask for the other's",
    "PAH-W004": "the key stands in the code that every visitor downloads",
    "PAH-W005": "it takes a talk with your model, which costs money and answers differently each time",
    "PAH-W006": "it would create or change an account",
    "PAH-W007": "it would start a payment",
    "PAH-W008": "it would mark something as paid",
    "PAH-W009": "it would spend something twice",
    "PAH-W010": "it would place an order",
    "PAH-W011": "it would guess at codes or passwords",
    "PAH-W014": "it would upload a file",
    "PAH-W016": "it takes a login token made for your app",
}
_BROWSER = lazy(r"\.(?:tsx|jsx|vue|svelte)$|(?:^|/)(?:static|public|assets|client|frontend)/.{0,300}\.[cm]?js$")


def _way(f):
    """(how to try this finding, or None; why not)"""
    if f.rule == "PAH-W015":
        return (_file, "") if "file" in f.message else (_address, "") if "address" in f.message else (None, "a command would run on this computer")
    if f.rule == "PAH-W012" and f.path.endswith((".sql", ".rules")):
        return None, "it lies in the rules of the database: ask it with the public key of your app"
    if f.rule == "PAH-W003" and "shows the form" in f.message:
        return None, "it would change an account"
    return _WAYS.get(f.rule), _WHY_NOT.get(f.rule, "it shows in the files, not in an answer")


def confirm(url: str, findings, addresses: Addresses, marks: list[tuple[str, str]] = (), headers: dict[str, str] | None = None) -> Outcome:
    """Ask the running app about each finding of medium weight and more, and for the files that should never be served. marks: files at the
    top of the app and a line of each, by which one is known again."""
    visitor = Visitor(url, headers)
    out = Outcome(visitor.base)
    seen: dict[tuple, tuple[str, str, str]] = {}
    with Listener() as listener:
        for f in findings:
            if f.severity not in ("critical", "high", "medium"):
                continue
            way, why = _way(f)
            if way is None:
                out.tried.append(Tried(f.rule, f.path, f.line, NOT_TRIED, why))
                continue
            routes = addresses.leading_to(f.path, f.line, f.message)
            fit = [r for r in routes if r.method in ("GET", "ANY") and not r.writes and (way is _admin or _places(r))]
            if not fit:
                if not routes or all(r.page for r in routes):
                    why = "it happens in the browser: open the page and try it there" if _BROWSER.search(f.path) else "no address of the app that leads to this line could be read from the code"
                elif all(r.method not in ("GET", "ANY") for r in routes):
                    why = f"it is a {routes[0].method} request ({routes[0].path}), and only GET is sent"
                elif any(r.writes for r in routes):
                    why = f"the code behind {next(r.path for r in routes if r.writes)} writes or sends something, and nothing here may be changed"
                else:
                    why = f"it could not be read from the code which value {routes[0].path} takes"
                out.tried.append(Tried(f.rule, f.path, f.line, NOT_TRIED, why))
                continue
            best = None
            for route in fit:
                key = (way.__name__, route.path, route.asks)
                if key not in seen and visitor.spent:
                    best = best or (NOT_TRIED, f"{MOST} requests or {SECONDS:.0f} seconds were used up", "")
                    break
                if key not in seen:
                    seen[key] = way(visitor, route, listener, list(marks))
                best = best or seen[key]
                if seen[key][0] == CONFIRMED:
                    best = seen[key]
                    break
            out.tried.append(Tried(f.rule, f.path, f.line, *best))
        for path, what in (("/.env", _SETTINGS), ("/.env.local", _SETTINGS), ("/.env.production", _SETTINGS), ("/.git/HEAD", re.compile(r"\Aref: refs/"))):
            got = visitor.get(path)
            if got and got.status == 200 and "html" not in got.kind and what.search(got.body):
                out.tried.append(Tried("PAH-W013", path, 0, CONFIRMED, "the app hands this file to whoever asks for it" + ("" if "git" in path else f" ({len(_SETTINGS.findall(got.body))} settings in it)"), f"GET {path}"))
    out.sent = visitor.sent
    return out


def marks_of(root) -> list[tuple[str, str]]:
    """Files at the top of an app and a line of each by which it is known again when the app hands it out. Never one with secrets in it."""
    out = []
    for name in ("package.json", "requirements.txt", "pyproject.toml", "manage.py", "app.py", "main.py", "server.js", "Dockerfile"):
        try:
            if (root / name).is_symlink() or not (root / name).is_file():
                continue
            lines = (root / name).read_text(encoding="utf-8", errors="replace")[:100_000].splitlines()
        except OSError:
            continue
        lines = [x for x in (line.strip() for line in lines) if 12 <= len(x) <= 200 and not re.search(r"(?i)key|secret|token|passw", x)]
        if lines:
            out.append((name, max(lines[:60], key=len)))
    return out


# --------------------------------------------------------------------------------------------- in words

_SAID = {
    "en": ("What the running app answered", "Asked {base} with {sent} GET requests and nothing else.", {"confirmed": "CONFIRMED", "not shown": "not shown", "not tried": "not tried"},
           "nothing to ask about", "Not shown is not safe: this one attempt did not show the hole. Fix those findings too."),
    "ko": ("실행 중인 앱의 답", "{base}에 GET 요청 {sent}건을 보냈고, 그 밖의 요청은 보내지 않았습니다.", {"confirmed": "확인됨", "not shown": "드러나지 않음", "not tried": "시도하지 않음"},
           "확인할 항목이 없습니다", "드러나지 않았다는 것은 안전하다는 뜻이 아닙니다. 이번 시도로 보이지 않았을 뿐이니 그 항목도 고치세요."),
}
_ORDER = {CONFIRMED: 0, NOT_SHOWN: 1, NOT_TRIED: 2}


def section(outcome: Outcome, lang: str = "en") -> Section:
    title, intro, words, nothing, end = _SAID.get(lang, _SAID["en"])
    rows = [Row(shown(f"{t.path}:{t.line}" if t.line else t.path), shown(of_message(t.said, lang)), shown(t.asked) if t.verdict != NOT_TRIED else "",
                ("high" if t.verdict == CONFIRMED else "quiet", words[t.verdict])) for t in sorted(outcome.tried, key=lambda t: (_ORDER[t.verdict], t.rule, t.path, t.line))]
    return Section(title, intro.format(base=outcome.base, sent=outcome.sent), rows or [Row(said=nothing)], end, f" --confirm {outcome.base}")
