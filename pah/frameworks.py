"""Routes that are not written as app.get('/path', (req, res) => …): tRPC procedures, NestJS controllers, Nuxt event handlers."""

from __future__ import annotations

import itertools
import posixpath
import re
from functools import lru_cache

from .appsec import Handler, _call_args, _close, _fn_span, _lhs_names, _split_args, _top_level
from .lazyre import lazy

_PROCEDURE = lazy(r"\.(query|mutation|subscription)\(\s{0,20}(?=async\b|\(|function\b)")
_NAMED = lazy(r"([\w$]{1,80})\s{0,9}(?::|=)\s{0,20}([\w$.]{0,80}[pP]rocedure\w{0,40}|t\.procedure)\b")


def procedures(src) -> list:
    """remove: protectedProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => …)"""
    text, out = src.text, []
    if "rocedure" not in text:
        return out
    named = list(itertools.islice(_NAMED.finditer(text), 1000))
    if short := [m.group(1) for m in itertools.islice(_SHORT.finditer(text), 40)]:  # const warden = dutyProcedure("WARDEN"); ban: warden.input(…)
        named += itertools.islice(re.finditer(rf"([\w$]{{1,80}})\s{{0,9}}(:)\s{{0,20}}(?={'|'.join(map(re.escape, short))})(?=[\w$]{{1,80}}\s{{0,20}}\.)", text), 1000)
        named.sort(key=lambda m: m.start())
    at = 0
    for m in itertools.islice(_PROCEDURE.finditer(text), 1000):
        while at + 1 < len(named) and named[at + 1].start() < m.start():
            at += 1
        if not named or named[at].start() > m.start() or m.start() - named[at].start() > 8000:
            continue
        span = _fn_span(text, m.end())
        if not span:
            continue
        guards = (named[at].group(2) if named[at].group(2) != ":" else "") + text[named[at].end():m.start()]
        # what the names of the procedures say of who may call them
        guards += " requireAdmin()" if re.search(r"(?i)admin|staff|superuser", named[at].group(2)) else " requireAuth()" if re.search(r"(?i)protected|private|authed|authenticated|user|member", named[at].group(2)) else ""
        names = _top_level(span[2].strip()[:_close(span[2].strip(), 0)]) if span[2].strip().startswith("{") else []
        given = tuple(n for p in names if p.partition(":")[0].strip() in ("input", "rawInput") for n in _lhs_names("{" + p + "}" if "{" not in p else p.partition(":")[2].strip()))
        out.append(Handler(src, span[0], span[1], "GET" if m.group(1) == "query" else "POST", f"{m.group(1)}:{named[at].group(1)}", guards, "action", given))
    return out


_SHORT = lazy(r"(?m)^[ \t]{0,40}const\s{1,9}([\w$]{1,80})\s{0,9}=\s{0,20}(?:t\.)?\w{0,60}[pP]rocedure\w{0,40}\s{0,9}[.(]")
_MADE = lazy(r"(?m)^[ \t]{0,40}(?:export\s{1,9})?const\s{1,9}([\w$]{1,80})\s{0,9}(?::[^=\n]{1,160})?=(?![=>])\s{0,20}")
_A_ROUTER = lazy(r"\b(?:t\.)?(?:router|createTRPCRouter|createRouter|mergeRouters)\s{0,9}\(\s{0,20}\{?")
_HUNG = lazy(r"([\w$]{1,60})\s{0,9}:\s{0,20}([\w$]{1,80})(?=\s{0,9}[,}\n])")
_FORBIDS = re.compile(r"\bFORBIDDEN\b|\b403\b|\b(?:is_?admin|isStaff|superuser|has_?role|require_?role|permissions?|roles?|scopes?)\b", re.I)
_FOR_ANYBODY = re.compile(r"(?i)^(?:me|is[A-Z_]\w*|am\w*|whoami|session|sign_?in|log_?in|login|status|check\w*|bootstrap|claim\w*)$")


def _statement(text: str, at: int) -> str:
    """The value a const is given, to where its statement ends."""
    depth, end = 0, min(len(text), at + 6000)
    for i in range(at, end):
        c = text[i]
        depth += (c in "([{") - (c in ")]}")
        if depth < 0 or not depth and (c == ";" or c == "\n" and not re.search(r"(?:=>|[=(,?:&|])\s*$", text[max(at, i - 40):i]) and not re.match(r"\s*(?:\??\.|=>|[?:&|])", text[i:i + 80])):
            return text[at:i]
    return text[at:end]


def procedure_kinds(project) -> tuple[dict[str, str], dict[str, str]]:
    """({procedure: "admin", "auth" or "open"}, {router: the name it is hung in under}) of the app's tRPC. adminProcedure is only the word of
    whoever named it: what counts is what the procedure does before it calls next()."""
    made: dict[str, str] = {}
    hung: dict[str, str] = {}
    for s in project.srcs.values():
        if s.lang != "js" or s.test or s.client or not ("rocedure" in s.text or "outer" in s.text and "rpc" in s.text.lower()):
            continue
        for m in itertools.islice(_MADE.finditer(s.text), 300):
            said = _statement(s.text, m.end())
            if _A_ROUTER.match(said):
                for h in itertools.islice(_HUNG.finditer(said), 200):
                    if h.group(2) not in ("true", "false", "null", "undefined") and not h.group(2)[0].isdigit():
                        hung[h.group(2)] = h.group(1)
                hung.setdefault(m.group(1), re.sub(r"_?[rR]outer$", "", m.group(1)))
            elif len(said) < 6000 and (re.search(r"[pP]rocedure\b|\.middleware\b|\bmiddleware\(|\bnext\(", said) or "next" in said):
                made.setdefault(m.group(1), said)
    kinds: dict[str, str] = {}
    for name, said in made.items():
        whole, seen, todo = said, {name}, [said]
        while todo and len(seen) < 30:
            for other in re.findall(r"[\w$]{2,80}", todo.pop()):
                if other in made and other not in seen:
                    seen.add(other)
                    whole += "\n" + made[other]
                    todo.append(made[other])
        if "rocedure" not in whole:
            continue
        kinds[name] = "admin" if _FORBIDS.search(whole) else "auth" if re.search(r"\bUNAUTHORIZED\b|\b401\b|!\s?ctx\.", whole) else "open"
    return kinds, hung


@lru_cache(maxsize=64)
def _routers(text: str) -> tuple[tuple[int, int, str, str], ...]:
    """(start, end, the name it is kept in, the name it is hung in under) of each router a file makes."""
    made = re.finditer(r"(?:\bconst\s{1,9}([\w$]{1,80})\s{0,9}(?::[^=\n]{1,120})?=|([\w$]{1,60})\s{0,9}:)\s{0,20}(?:t\.)?(?:router|createTRPCRouter|createRouter)\s{0,9}\(", text)
    return tuple((m.start(), _close(text, m.end() - 1), m.group(1) or "", m.group(2) or "") for m in itertools.islice(made, 60))


def say_who_may_call(h, kinds: dict[str, str], hung: dict[str, str]) -> None:
    """Puts what the procedure really checks, and the name its router is hung in under, in the place of what its name says."""
    verb, _, name = h.path.partition(":")
    if verb not in ("query", "mutation", "subscription"):
        return
    base = re.match(r"\s*(?:t\.)?([\w$]{1,80})", h.guards)
    kind = kinds.get(base.group(1)) if base else None
    if kind:
        rest = h.guards[base.end():].replace(" requireAdmin()", "").replace(" requireAuth()", "")
        h.guards = "procedure" + rest + {"admin": " requireAdmin()", "auth": " requireAuth()", "open": ""}[kind]
    if _FOR_ANYBODY.match(name):
        return
    inside = None
    for start, end, const, key in _routers(h.src.text):
        if start > h.start:
            break
        if end > h.start:
            inside = hung.get(const, "") if const else key
            if inside and re.match(r"(?i)admin", inside):
                break
    if inside and re.match(r"(?i)(?:super_?)?admin(?:istration|s|panel)?$", inside):
        h.path = f"{verb}:/admin.{name}"


_CONTROLLER = lazy(r"@Controller\s{0,9}\(")
_CLASS = lazy(r"\bclass\s{1,9}[\w$]{1,80}[^{;]{0,300}\{")
_VERB = lazy(r"@(Get|Post|Put|Patch|Delete|All)\s{0,9}\(")
_GIVEN = re.compile(r"@(Body|Param|Query|Headers|UploadedFiles?|Cookies|RawBody)\b")
_METHOD = re.compile(r"\s{0,200}(?:(?:public|protected|async|static)\s{1,20}){0,3}([\w$]{1,80})\s{0,20}(?=\()")


def controllers(src) -> list:
    """@Controller('links') class … { @Post('preview') preview(@Body() dto) {…} }"""
    text, out = src.text, []
    if "@Controller" not in text:
        return out
    for c in itertools.islice(_CONTROLLER.finditer(text), 20):
        opened = _CLASS.search(text, c.end(), c.end() + 6000)
        if not opened:
            continue
        end = _close(text, opened.end() - 1)
        above = max(text.rfind("\n}", 0, c.start()), text.rfind(";", 0, c.start())) + 1
        whole = text[above:opened.end()]
        base = re.search(r"['\"`]([^'\"`\n]{0,200})['\"`]", _call_args(text, c.end() - 1))
        for v in itertools.islice(_VERB.finditer(text, opened.end(), end), 500):
            at = _close(text, v.end() - 1)
            sub = re.match(r"\s*['\"`]([^'\"`\n]{0,200})['\"`]", text[v.end():at])
            for _ in range(12):  # the decorators below it
                more = re.compile(r"\s*@[\w$.]{1,80}\s{0,9}").match(text, at)
                if not more:
                    break
                at = _close(text, more.end()) if text.startswith("(", more.end()) else more.end()
            m = _METHOD.match(text, at)
            span = _fn_span(text, m.end()) if m else None
            if not span:
                continue
            before = max(text.rfind("}", opened.end(), v.start()), text.rfind(";", opened.end(), v.start()), opened.end())
            given, raw, typed = [], [], []
            for part in _split_args(span[2]):
                where = _GIVEN.search(part)
                name = re.search(r"([\w$]{1,80})\s*(?:\?\s*)?(?::[^\n]*)?$", _bare(part)) if where else None
                if name:
                    given.append(name.group(1))
                    if where.group(1) == "Body" and re.search(r":\s*(?:any|unknown|object|Record<|Partial<|Prisma\.)", part) and not re.search(r"Body\(\s*[^)\s]", part):
                        raw.append(name.group(1))
                    elif where.group(1) == "Body" and re.search(r"Body\(\s*\)", part) and (kind := re.search(r":\s*([A-Z][\w$]{0,80})\s*(?:$|=)", part)):
                        typed.append((name.group(1), kind.group(1)))
            path = "/" + "/".join(p.strip("/") for p in (base.group(1) if base else "", sub.group(1) if sub else "") if p.strip("/"))
            h = Handler(src, span[0], span[1], {"ALL": "ANY"}.get(v.group(1).upper(), v.group(1).upper()), path, whole + "\n" + text[before:at], "route", tuple(given))
            h.raw, h.typed = tuple(raw), tuple(typed)
            out.append(h)
    return out


_PIPE = lazy(r"\bwhitelist\s{0,9}:\s{0,9}true\b|\bexcludeExtraneousValues\b|\bZodValidationPipe\b|\bcreateZodDto\b|\bnestjs-zod\b")


def unchecked_body(h, project) -> tuple[str, ...]:
    """The bodies of a Nest route that arrive with every field the client put in: a type is gone when the program runs, and a class keeps
    out what it does not name only behind a ValidationPipe with whitelist: true."""
    if project.piped is None:
        project.piped = any(s.lang == "js" and _PIPE.search(s.text) for s in project.srcs.values())
    out = []
    for name, kind in h.typed:
        only_a_type = re.compile(rf"\b(?:interface\s+{re.escape(kind)}\b|type\s+{re.escape(kind)}\s*=)")
        if not project.piped or any(kind in s.text and only_a_type.search(s.text) and "z.infer" not in s.text for s in project.srcs.values() if s.lang == "js"):
            out.append(name)
    return tuple(out)


_MODULE = lazy(r"\bexport\s{1,9}(?:(?:async\s{1,9})?function\s{1,9}(loader|action|clientLoader|clientAction)\s{0,9}(?=\()|const\s{1,9}(loader|action)\s{0,9}(?::[^=\n]{1,120})?=\s{0,9}(?:async\s{0,9})?(?:function\s{0,9})?(?=\())")
_ROUTER = lazy(r"@remix-run/|react-router|\b(?:Loader|Action)(?:Function)?Args\b|\bRoute\.(?:Loader|Action)Args\b|@shopify/remix")


def route_modules(src, file_guards: str) -> list:
    """app/routes/invoices.$id.tsx of a Remix or React Router app: loader answers a GET, action everything else."""
    text, out = src.text, []
    if "loader" not in text and "action" not in text or not (_ROUTER.search(text) or re.search(r"(?:^|/)app/routes/", src.rel)):
        return out
    for m in itertools.islice(_MODULE.finditer(text), 10):
        name = m.group(1) or m.group(2)
        span = _fn_span(text, m.end())
        if not span or name.startswith("client"):
            continue
        stem = re.sub(r"^(?:.*/)?routes/|\.[cm]?[jt]sx?$|/route$|/index$", "", src.rel)
        out.append(Handler(src, span[0], span[1], "GET" if name == "loader" else "POST", "/" + stem.replace(".", "/").replace("$", ":"), file_guards, "route"))
    return out


_LOAD = lazy(r"\bexport\s{1,9}(?:const\s{1,9}load\s{0,9}(?::[^=\n]{1,120})?=\s{0,9}\(?\s{0,9}(?:async\s{0,9})?(?:function\s{0,9})?(?=\()|(?:async\s{1,9})?function\s{1,9}load\s{0,9}(?=\())")
_ACTIONS = lazy(r"\bexport\s{1,9}const\s{1,9}actions\s{0,9}(?::[^={\n]{1,120})?=\s{0,20}(?=\{)")
_ACTION = re.compile(r"\s{0,200}(?:['\"]?([\w$-]{1,80})['\"]?\s{0,20}:\s{0,20}(?:async\s{0,20})?(?:function\s{0,20}(?:[\w$]{1,80}\s{0,20})?)?|(?:async\s{1,20})?([\w$]{1,80})\s{0,20})(?=\()")


def form_actions(src, file_guards: str) -> list:
    """src/routes/clay/+page.server.ts of a SvelteKit app: load answers the GET, every entry of actions a form that is posted."""
    text, out = src.text, []
    base = posixpath.basename(src.rel)
    if not base.startswith(("+page.server.", "+layout.server.")):
        return out
    where = "/" + re.sub(r"^(?:.*/)?routes/|(?:^|/)\+[\w.]+$|\([\w-]{1,60}\)/", "", src.rel if "/" in src.rel else "")
    if m := _LOAD.search(text):
        if span := _fn_span(text, m.end()):
            out.append(Handler(src, span[0], span[1], "GET", where, file_guards, "route"))
    if m := _ACTIONS.search(text):
        end = _close(text, m.end())
        at = m.end() + 1
        while at < end and len(out) < 100:
            a = _ACTION.match(text, at)
            span = _fn_span(text, a.end()) if a else None
            if span:
                name = a.group(1) or a.group(2)
                out.append(Handler(src, span[0], span[1], "POST", where if name == "default" else f"{where}?/{name}", file_guards, "route"))
                at = span[1]
            comma = text.find(",", at, end)
            if comma < 0:
                break
            at = comma + 1
    return out


_CALLABLE = lazy(r"\bonCall\s{0,9}(?:<[^<>\n]{0,200}>)?\(\s{0,99}(?:\{[^{}]{0,400}\}\s{0,9},\s{0,99})?(?:async\s{0,9})?(?:function\s{0,9})?(?=\()")


def callables(src, file_guards: str) -> list:
    """exports.setRole = functions.https.onCall(async (data, context) => …): anybody with the app's public key may call it."""
    text, out = src.text, []
    if "onCall" not in text:
        return out
    for m in itertools.islice(_CALLABLE.finditer(text), 200):
        span = _fn_span(text, m.end())
        if not span:
            continue
        first = re.match(r"\s*(\{[^{}]{0,200}\}|[\w$]{1,60})", span[2])
        named = re.search(r"([\w$]{1,80})\s*=\s*[^=\n]{0,120}$", text[max(0, m.start() - 200):m.start()])
        names, raw = (), ()
        if first and first.group(1).startswith("{"):  # async ({ data, auth }) => …
            names = tuple(n for p in _top_level(first.group(1)) if p.partition(":")[0].strip() == "data" for n in _lhs_names("{" + p + "}"))
            raw = names if len(names) == 1 else ()
        elif first and first.group(1) != "request":
            names = raw = (first.group(1),)
        h = Handler(src, span[0], span[1], "POST", f"call:{named.group(1)}" if named else "", file_guards, "action", names)
        h.raw = raw
        out.append(h)
    return out


def _bare(part: str) -> str:
    """`@Param('id', ParseIntPipe) id: number` without its decorators."""
    part = part.strip()
    for _ in range(4):
        m = re.match(r"@[\w$.]{1,80}\s*", part)
        if not m:
            break
        part = part[_close(part, m.end()) if part.startswith("(", m.end()) else m.end():].strip()
    return part.partition("=")[0].strip()


_EVENTS = lazy(r"\b(?:defineEventHandler|eventHandler|defineCachedEventHandler|cachedEventHandler|defineAuthEventHandler|defineProtectedEventHandler)\s{0,9}(?:<[^<>\n]{0,200}>)?\(")


def event_handlers(src, file_guards: str) -> list:
    """server/api/preview.post.ts of a Nuxt or Nitro app"""
    text, out = src.text, []
    if "ventHandler" not in text:
        return out
    for m in itertools.islice(_EVENTS.finditer(text), 50):
        fn = re.compile(r"\s*(?:\{[^{}]{0,300}\bhandler\s*:\s*)?(?:async\s*)?(?=\()").match(text, m.end())
        span = _fn_span(text, fn.end()) if fn else None
        if span:
            stem = posixpath.splitext(src.rel)[0]
            stem, method = (stem.rsplit(".", 1) + [""])[:2] if re.search(r"\.(?:get|post|put|patch|delete)$", stem) else (stem, "")
            path = "/" + re.sub(r"^(?:.*/)?server/(?:routes/)?|/index$", "", stem) if "server/" in src.rel else ""
            guard = m.group() if re.search(r"Auth|Protected", m.group()) else ""
            out.append(Handler(src, span[0], span[1], method.upper() or "ANY", path, guard + " " + file_guards, "route"))
    return out


_APART = re.compile(r"(?:async\s*)?(?:function\s*(?:[\w$]{1,80}\s*)?)?\(\s*(\{[^{}()]{1,200}\})\s*(?::[^,()]{0,200})?(?:,[^()]{0,200})?\)\s*(?::[^={()]{1,120})?(?:=>|\{)")


def taken_apart(inner: str) -> tuple[re.Match, tuple[str, ...], tuple[str, ...]] | None:
    """app.post('/fetch', async ({ body }, res) => …): (the function, its names that hold what was sent, those that hold all of it)."""
    m = _APART.search(inner)
    if not m:
        return None
    held = [(p.partition(":")[0].strip(), n) for p in _top_level(m.group(1)) for n in _lhs_names("{" + p + "}")]
    names = tuple(n for key, n in held if key in ("body", "query", "params", "files", "file", "cookie", "cookies"))
    return (m, names, tuple(n for key, n in held if key == "body")) if names else None
