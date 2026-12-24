"""The addresses of an app, read from its code: which request leads to a line. `--confirm` asks the running app with them.

A line stands in a route, in a controller that a router file names, in a helper that a route calls, or in a template that a route shows.
Prefixes are followed to where a router is hung in: app.use("/api", router), include_router(prefix=...), url_prefix=..., include("shop.urls")."""
from __future__ import annotations

import itertools
import posixpath
import re
import urllib.parse
from dataclasses import dataclass

from .appsec import JS_ROUTE, Handler, _call_args, _close_class, _split_args
from .signins import _functions, _hung_in, _imports, _py_module, _resolve

HELD = re.compile(r":([A-Za-z_]\w{0,60})\??(?:\([^()]{0,60}\))?|\[{1,2}(?:\.\.\.)?([\w-]{1,60})\]{1,2}|\{([A-Za-z_]\w{0,60})(?::\w+)?\}|<(?:\w{1,20}:)?([A-Za-z_]\w{0,60})>")
_ASKS = re.compile(r"\b(?:req|request|ctx|c\.req)\.query\.([A-Za-z_]\w{0,40})|\b(?:searchParams|query|args|values|query_params|GET)\??\.get(?:All|list)?\(\s{0,40}['\"]([\w-]{1,40})['\"]"
                   r"|\.query\(\s{0,40}['\"]([\w-]{1,40})['\"]\s{0,40}\)|\b(?:args|values|GET|query_params|query)\[\s{0,40}['\"]([\w-]{1,40})['\"]\s{0,40}\]")
_TAKEN = re.compile(r"\{([^{}]{1,300})\}\s{0,9}=\s{0,9}(?:await\s{1,9})?(?:(?:req|request|ctx)\.query|searchParams|Object\.fromEntries\([^\n]{0,60}searchParams)\b")
_WRITES = re.compile(r"(?i)\.(?:create|createMany|insert|insertOne|insertMany|update|updateOne|updateMany|upsert|delete|deleteOne|deleteMany|destroy|remove|save|bulkCreate|increment|decrement|findByIdAnd\w{1,40}|findOneAnd\w{1,40}|add|commit)\s{0,9}\("
                     r"|\b(?:insert\s{1,9}into|update\s{1,9}\w{1,60}\s{1,9}set|delete\s{1,9}from|drop\s{1,9}table)\b|\b(?:charges?\.create|unlink|rmtree|writeFile|exec|spawn|subprocess)\w{0,40}\s{0,9}[(.]")
_BY_NAME = re.compile(r"(?<![\w$])(?:delete|remove|update|insert|destroy|save|reset|send|charge|refund|pay|create|add)(?:_[a-z]|[A-Z])\w{0,60}\s{0,9}\(")
_HARMLESS = re.compile(r"send_?(?:[fF]ile|[sS]tatus|[jJ]son|[eE]rror|[rR]esponse|from_directory)|(?:remove|add|update)_?(?:[hH]eader|[eE]vent|[cC]lass)|create\w{0,40}(?:Client|_client|Hash|Hmac|Connection|_connection|Pool|_engine|Logger|Error|Element|Context|Stream|Response)\b")
_SETS = re.compile(r"\b(?:searchParams|headers|params|cookies|new Set|new Map|res)\b[^\n;]{0,60}\.(?:add|delete|set)\s{0,9}\(")
_LEAVES = re.compile(r"(?i)log_?-?out|sign_?-?out|delete|remove|destroy|reset|unsubscribe|purge|clear|shutdown|restart|cron|send|pay|charge|refund|deploy|seed|migrate")
_TEMPLATE = re.compile(r"\.(?:ejs|html?|njk|pug|hbs|handlebars|jinja2?|j2|twig|liquid|mustache|eta)$", re.I)
_SHOWS = re.compile(r"(?:render\w{0,40}|TemplateResponse|template_name|get_template|view)\s{0,9}[(=]([^;]{0,200})")
_CHAIN = re.compile(r"\.route\(\s{0,40}(['\"`])(/[^'\"`\n]{0,300})\1\s{0,9}\)")
_LINK = re.compile(r"\s{0,200}\.\s{0,9}(get|post|put|patch|delete|all)\s{0,9}(?=\()")


@dataclass
class Route:
    method: str
    path: str
    file: str
    first: int
    last: int
    asks: tuple[str, ...] = ()  # the names it reads from the query
    writes: bool = False
    body: str = ""
    page: bool = False  # what a browser draws, perhaps without the server

    @property
    def held(self) -> list[str]:
        """The parts of the address that stand for a value: /orders/:id, /orders/[id], /orders/{id}, /orders/<int:id>."""
        return [next(g for g in m if g) for m in HELD.findall(self.path)]

    def at(self, values: dict[str, str]) -> str:
        return HELD.sub(lambda m: urllib.parse.quote(values.get(next(g for g in m.groups() if g), "1"), safe=""), self.path)


def _joined(*parts: str) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p.strip("/")) + ("/" if parts[-1].endswith("/") and parts[-1].strip("/") else "")


def _hang(own: list[tuple[str, str, str]]) -> dict[str, list[str]]:
    """(the outer file, the inner file, under which address) -> every address a file hangs under, seen from the root."""
    inner = {b for _, b, _ in own}
    out: dict[str, list[str]] = {a: [""] for a, _, _ in own if a not in inner}
    for _ in range(5):
        before = sum(map(len, out.values()))
        for a, b, at in own:
            for p in out.get(a, [])[:3]:
                full = _joined(p, at) if at.strip("/") or p else ""
                if full not in out.setdefault(b, []) and len(out[b]) < 3:
                    out[b].append(full)
        if sum(map(len, out.values())) == before:
            break
    return out


def _js_mounts(project) -> list[tuple[str, str, str]]:
    own = []
    for s in project.srcs.values():
        if s.lang != "js" or s.test or s.client or not re.search(r"\.(?:use|route|register)\(|\brequire\(|\bimport\b", s.text):
            continue
        known = _imports(s.text)
        for m in itertools.islice(re.finditer(r"(?<![\w$])[\w$]{1,40}\.(?:use|route|register)(?=\()", s.text), 300):
            args = _split_args(_call_args(s.text, m.end()))
            if len(args) < 2 and ".use" not in m.group():
                continue
            at = args[0].strip().strip("'\"`") if args and args[0].strip()[:1] in "'\"`" else ""
            under = re.search(r"prefix\s{0,9}:\s{0,9}['\"`](/[^'\"`\n]{0,120})", args[-1]) if args else None
            for said in args[1:] if at else args[:1] if under else args[-1:]:
                direct = re.search(r"(?:require|import)\(\s{0,40}['\"]([./@~][^'\"\n]{1,200})['\"]", said)
                spec = direct.group(1) if direct else next((known[n] for n in reversed(re.findall(r"[A-Za-z_$][\w$]*", said)) if n in known), "")
                there = _resolve(s, spec, project) if spec else None
                if there is not None and there is not s and not there.client and (_hung_in(there.text) or JS_ROUTE.search(there.text) or _CHAIN.search(there.text) or under):
                    own.append((s.rel, there.rel, under.group(1) if under else at))
        for m in itertools.islice(re.finditer(r"(?m)^\s{0,40}([\w$]{1,60})\(\s{0,9}(?:router|app)\b|\brequire\(\s{0,9}['\"]([./][^'\"\n]{1,200})['\"]\s{0,9}\)\(\s{0,9}(?:router|app)\b", s.text), 200):
            spec = m.group(2) or known.get(m.group(1), "")  # routes(router): a file that hangs its addresses into the router it is given
            there = _resolve(s, spec, project) if spec else None
            if there is not None and there is not s:
                own.append((s.rel, there.rel, ""))
    return own


def _py_mounts(project) -> list[tuple[str, str, str]]:
    own = []
    for s in project.srcs.values():
        if s.lang != "py" or s.test:
            continue
        for m in itertools.islice(re.finditer(r"\.(?:register_blueprint|include_router)(?=\()", s.text), 300):
            args = _call_args(s.text, m.end(), py=True)
            name = re.match(r"\s*([\w.]{1,120})", args)
            said = re.search(r"\b(?:url_)?prefix\s{0,9}=\s{0,9}(?:f?['\"]([^'\"\n{}]{0,120})['\"]|[\w.]{0,80}?(\w{1,60})\s{0,9}(?:,|\)|$))", args)
            at = said.group(1) or "" if said else ""
            if said and said.group(2):  # prefix=settings.API_V1_STR
                at = next((v.group(1) for x in project.srcs.values() if x.lang == "py" and (v := re.search(rf"\b{said.group(2)}\s{{0,9}}(?::\s{{0,9}}\w{{1,20}}\s{{0,9}})?=\s{{0,9}}['\"](/[^'\"\n]{{0,120}})['\"]", x.text))), "")
            there = _py_file(name.group(1).split(".")[0], s, project) if name else None
            if there is not None and there is not s:
                own.append((s.rel, there.rel, at))
        if "urlpatterns" in s.text:
            for m in itertools.islice(re.finditer(r"\b(?:(?:re_)?path|url)\(\s{0,40}r?(['\"])([^'\"\n]{0,200})\1\s{0,40},\s{0,40}include\(\s{0,40}\(?\s{0,9}(?:['\"]([\w.]{1,120})['\"]|([\w.]{1,120}))", s.text), 300):
                at, tail = _plain(m.group(2)), (m.group(3) or m.group(4)).replace(".", "/")
                hit = [r for r in project.srcs if r == tail + ".py" or r.endswith("/" + tail + ".py")]
                if at is not None and len(hit) == 1 and hit[0] != s.rel:
                    own.append((s.rel, hit[0], at))
    return own


def _py_file(name: str, src, project):
    """The file of a router, the one beside this file where several are called the same."""
    if there := _py_module(name, src, project):
        return there
    said = re.search(rf"(?m)^[ \t]*from\s+\.?([\w.]{{1,120}})\s+import\s[^\n]{{0,300}}\b{re.escape(name)}\b", src.text)
    here = posixpath.dirname(src.rel)
    for stem in (said.group(1).replace(".", "/") if said else name, f"{said.group(1).replace('.', '/')}/{name}" if said else name):
        if (beside := posixpath.join(here, stem + ".py")) in project.srcs:
            return project.srcs[beside]
    return None


def _plain(said: str) -> str | None:
    """A Django address as one with names in it: ^notes/(?P<pk>\\d+)/$ is notes/<pk>/. None where it is more of a pattern than that."""
    said = re.sub(r"\(\?P<(\w{1,60})>(?:[^()]|\([^()]{0,60}\)){0,120}\)", r"<\1>", said.strip().lstrip("^"))
    said = re.sub(r"\((?!\?)[^()]{1,80}\)", "<value>", said).removesuffix("$").replace(r"\.", ".").replace("/?", "/")
    return None if re.search(r"[\\()\[\]*+?|^$]", said) else said


_URL = re.compile(r"\b(?:(?:re_)?path|url)(?=\()")


def _quoted(said: str) -> str:
    m = re.match(r"\s{0,40}r?(['\"])([^'\"\n]{0,200})\1", said)
    return m.group(2) if m else "("


def _url_lists(text: str) -> list[tuple[int, int, str]]:
    """The lists of addresses in a urls.py that are taken in under an address further down: (from, to, address)."""
    out = []
    for m in itertools.islice(re.finditer(r"(?m)^(\w{1,80})\s{0,9}=\s{0,9}\[", text), 100):
        taken = re.search(rf"r?(['\"])([^'\"\n]{{0,200}})\1\s{{0,40}},\s{{0,40}}include\(\s{{0,40}}\(?\s{{0,40}}{m.group(1)}\b", text)
        if taken and (at := _plain(taken.group(2))) is not None:
            end = text.find("\n]", m.end())
            out.append((m.start(), end if end > 0 else len(text), at))
    return out


def _named(project, hung: dict[str, list[str]]) -> dict[tuple[str, str], list[tuple[str, str]]]:
    """(file, function or class) -> the (method, address) that it answers, where the router names it and it stands elsewhere."""
    out: dict[tuple[str, str], list[tuple[str, str]]] = {}

    def add(rel: str, name: str, method: str, path: str, by: str) -> None:
        for p in hung.get(by, [""]):
            one = (method, _joined(p, path))
            if one not in out.setdefault((rel, name), []):
                out[rel, name].append(one)

    for s in project.srcs.values():
        if s.test or s.client:
            continue
        if s.lang == "js":
            known = _imports(s.text)
            found = [({"del": "DELETE", "all": "ANY"}.get(m.group(2), m.group(2).upper()), m.group(4), s.text.find("(", m.start(2))) for m in itertools.islice(JS_ROUTE.finditer(s.text), 1000)]
            for m in itertools.islice(_CHAIN.finditer(s.text), 500):
                at = m.end()
                while link := _LINK.match(s.text, at):
                    found.append(({"all": "ANY"}.get(link.group(1), link.group(1).upper()), m.group(2), link.end()))
                    at = link.end() + len(_call_args(s.text, link.end())) + 2
            for method, path, at in found:
                args = _split_args(_call_args(s.text, at))
                words = re.findall(r"[A-Za-z_$][\w$]*(?:\.[\w$]+)*", args[-1]) if args and "=>" not in args[-1] and "function" not in args[-1] else []
                if not words:
                    continue
                first, _, rest = words[-1].partition(".")
                there = _resolve(s, known[first], project) if first in known else s
                if there is not None:
                    add(there.rel, rest.split(".")[-1] or first, method, path, s.rel)
        elif "urlpatterns" in s.text:
            lists = _url_lists(s.text)
            for m in itertools.islice(_URL.finditer(s.text), 1000):
                args = _split_args(_call_args(s.text, m.end(), py=True))
                path = _plain(_quoted(args[0])) if len(args) > 1 else None
                if path is None or re.match(r"\s{0,40}include\b", args[1]):
                    continue
                view = re.search(r"(\w{1,80})\.as_view\(", args[1]) or re.search(r"(\w{1,80})['\"\s)]{0,9}$", args[1])
                if not view:
                    continue
                name, over = view.group(1), next((at for a, b, at in lists if a < m.start() < b), "")
                where = [r for r, x in project.srcs.items() if x.lang == "py" and re.search(rf"(?m)^(?:async def|def|class) {name}\b", x.text)]
                near = [r for r in where if posixpath.dirname(r) == posixpath.dirname(s.rel)] or [r for r in where if r.startswith(posixpath.dirname(s.rel) + "/")] or where
                if len(near) == 1:
                    add(near[0], name, "ANY", _joined(over, path) if over else path, s.rel)
    return out


def _name_at(src, start: int, end: int, known: dict[str, list]) -> list[str]:
    """What the function there is called, and in Python the class around it."""
    if src.rel not in known:
        known[src.rel] = _functions(src)
    names = [name for a, b, _, name in known[src.rel] if a == start and b == end or a <= start and end <= b and end - start > (b - a) * .8]
    if src.lang == "py":
        names += re.findall(r"(?m)^class (\w+)", src.text[:start])[-1:]
        names += re.findall(r"^\s*(?:async\s+)?def\s+(\w+)", src.text[start:start + 200])
    return names


class Addresses:
    """What a request can reach in one project."""

    def __init__(self, project) -> None:
        self.project, self.known, self.routes = project, {}, []
        if project is None:
            return
        hung = _hang(_js_mounts(project) + _py_mounts(project))
        named, used = _named(project, hung), set()
        for h in project.asked:
            if h.kind not in ("route", "file", "page") or h.src.test or h.outer:
                continue
            ways = []
            for name in _name_at(h.src, h.start, h.end, self.known):
                if (h.src.rel, name) in named:
                    ways += named[h.src.rel, name]
                    used.add((h.src.rel, name))
            if not ways and h.path:
                ways = [(h.method, _joined(up, h.path) if up else "/" + h.path.lstrip("/")) for up in hung.get(h.src.rel, [""])]
            for method, path in dict.fromkeys(ways[:3]):
                self._add(h, method, path)
        for (rel, name), ways in named.items():  # a class that only says which template it shows, a function that calls its request something else
            src = project.srcs[rel]
            if (rel, name) in used or src.test:
                continue
            at = re.search(rf"(?m)^class {re.escape(name)}\b[^\n]{{0,300}}:", src.text) if src.lang == "py" else None
            span = (at.start(), _close_class(src.text, at)) if at else next(((a, b) for a, b, _, n in self._functions(src) if n == name), None)
            for method, path in ways[:3] if span else ():
                self._add(Handler(src, *span, method), method, path)

    def _functions(self, src) -> list:
        if src.rel not in self.known:
            self.known[src.rel] = _functions(src)
        return self.known[src.rel]

    def _add(self, h, method: str, path: str) -> None:
        body = h.body
        names = [next(g for g in m if g) for m in _ASKS.findall(body)]
        for m in _TAKEN.findall(body):
            names += [p.split(":")[0].split("=")[0].strip() for p in m.split(",")]
        held = {next(g for g in m if g) for m in HELD.findall(path)}
        if h.src.lang == "py" and h.path:  # Flask and FastAPI; what a Django view is given stands in its address
            names += [p for p in h.params if p not in ("request", "self", "db", "session", "user", "current_user")]
        writes = bool(_WRITES.search(_SETS.sub(" ", body)) or _LEAVES.search(path) or any(not _HARMLESS.match(m.group()) for m in _BY_NAME.finditer(body)))
        asks = tuple(dict.fromkeys(n for n in names if n not in held and re.fullmatch(r"[\w-]{1,40}", n)))[:8]
        self.routes.append(Route(method, path, h.src.rel, h.src.line(h.start), h.src.line(max(h.start, h.end - 1)), asks, writes, body, h.kind == "page"))

    def leading_to(self, path: str, line: int, message: str = "") -> list[Route]:
        """The routes whose request reaches this line, at most four, those that can be asked with GET first."""
        inside = [r for r in self.routes if r.file == path and r.first <= line <= r.last]
        if inside:
            least = min(r.last - r.first for r in inside)
            return self._best([r for r in inside if r.last - r.first == least])
        if said := re.match(r"(?:GET|POST|PUT|PATCH|DELETE|ANY) (/\S*)", message):
            if hit := [r for r in self.routes if r.path == said.group(1) or r.file == path and r.path.endswith(said.group(1))]:
                return self._best(hit)
        src = self.project.srcs.get(path) if self.project else None
        if _TEMPLATE.search(path):
            base = posixpath.basename(path)
            stem = base[:_TEMPLATE.search(base).start()]
            shown = re.compile(rf"['\"/]{re.escape(stem)}(?:\.\w{{1,10}})?['\"]")
            return self._best([r for r in self.routes if any(shown.search(m) for m in _SHOWS.findall(r.body))])
        return self._best(self._through(src, line)) if src is not None and not src.client else []

    def _through(self, src, line: int) -> list[Route]:
        """A helper: the routes that call the function around this line, or call one that calls it."""
        around = sorted((b - a, name) for a, b, _, name in self._functions(src) if name and src.line(a) <= line <= src.line(max(a, b - 1)))
        if not around:
            return []
        todo, seen = [(around[0][1], src.rel)], set()
        for _ in range(3):
            following = []
            for name, rel in todo:
                if (name, rel) in seen or len(name) < 3:
                    continue
                seen.add((name, rel))
                stem = posixpath.splitext(posixpath.basename(rel))[0]
                stem = posixpath.basename(posixpath.dirname(rel)) if stem in ("index", "__init__") else stem
                calls = re.compile(rf"(?<![\w$]){re.escape(name)}\s{{0,9}}\(")

                def knows(other: str, rel=rel, stem=stem) -> bool:
                    return other == rel or bool(stem) and re.search(rf"(?<![\w$]){re.escape(stem)}(?![\w$])", self.project.srcs[other].text) is not None

                if hit := [r for r in self.routes if calls.search(r.body) and knows(r.file)]:
                    return hit
                for other, s in itertools.islice(self.project.srcs.items(), 3000):
                    if s.test or s.client or s.lang != src.lang or not calls.search(s.text) or not knows(other):
                        continue
                    following += [(n, other) for a, b, _, n in self._functions(s) if n and n != name and calls.search(s.text, a, b)][:5]
            todo = following[:12]
        return []

    @staticmethod
    def _best(routes: list[Route]) -> list[Route]:
        return sorted(routes, key=lambda r: (r.method not in ("GET", "ANY"), r.writes, not (r.asks or r.held)))[:4]
