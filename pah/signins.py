"""Who is asking, in the code of an app: login tokens whose signature nobody checks (PAH-W016), payment events nobody signed (PAH-W008),
passwords that can be tried without end (PAH-W011), and the guards that stand where a router is mounted instead of at its routes."""
from __future__ import annotations

import itertools
import posixpath
import re

from .appsec import (CODE_PATH, FULFIL, _close, JS_FILE_GUARD, JS_ROUTE, PROVIDER_CHECK, PY_DEF, R_CODE, R_PAYMENT, R_TOKEN, VERIFY, file_guards, _call_args,
                     _py_def_span, _resolve, _says, _split_args, js_functions, limited)

# --------------------------------------------------------------------------------------------- tokens

_DECODES_JS = re.compile(r"(?<![\w$.])(?:(?:jwt|jose|jsonwebtoken|JWT|jsonWebToken)\.(?:decode|decodeJwt)|decodeJwt|jwt_?[dD]ecode|decodeJWT)\s*(?:(?:<[^<>\n]{1,80}>)\s*)?\(\s*([^\n]{1,300})"
                         r"|\bJSON\.parse\(\s*(?:Buffer\.from|atob|decodeURIComponent|base64\w*|new\s+TextDecoder)\b([^\n]{0,200}\.split\(\s*['\"]\.['\"]\s*\)\s*\[\s*1\s*\][^\n]{0,120})")
_DECODES_PY = re.compile(r"\b(?:jwt|jose_jwt|pyjwt)\.(?:get_unverified_claims|decode_complete|decode)\s*\(|(?<![\w.])get_unverified_claims\s*\(")
# const [, payload] = token.split('.'); JSON.parse(Buffer.from(payload, 'base64url')) - and payload = token.split('.')[1]; json.loads(b64decode(payload))
_BY_HAND = re.compile(r"\bJSON\.parse\(\s*(?:(?:Buffer\.from|atob|decodeURIComponent|base64\w*(?:\.\w+)?|new\s+TextDecoder\(\)\.decode)\(\s*){1,3}([\w$]{1,60})|\bjson\.loads\(\s*(?:(?:base64\.)?(?:urlsafe_|standard_)?(?:b64decode|b64_decode|base64url_decode)\(\s*)(\w{1,60})")
_UNSIGNED_PY = re.compile(r"[\"']verify_signature[\"']\s*:\s*False|\bverify\s*=\s*False|\balgorithms\s*=\s*(?:\[\s*)?[\"'][nN]one[\"']")
_UNSIGNED_JS = re.compile(r"\b(?:jwt|jsonwebtoken|jose|JWT)?\.?(?:verify|jwtVerify)\s*\(")
_NO_ALGORITHM = re.compile(r"algorithms\s*:\s*\[[^\]]{0,80}['\"]none['\"]", re.I)
_VERIFIES = re.compile(r"\bjwtVerify\s*\(|\b(?:jwt|jsonwebtoken|jose|JWT)\.verify\s*\(|\bverify(?:Id)?Token\s*\(|\bverify(?:Jwt|JWT|AccessToken|SessionToken|Session)\w{0,20}\s*\(|\bcompactVerify\s*\(|\bsubtle\.verify\s*\(|\bcreateHmac\s*\(|\bcreateVerify\s*\("
                       r"|\bhmac\.(?:new|compare_digest)\b|\bverify_(?:id_|oauth2_|access_)?token\s*\(|\bverify_signature\b[\"']?\s*:\s*True")
_FROM_REQUEST = re.compile(r"(?i)authorization|\b(?:get|get_?signed_?|use)?cookies?\b|\bheaders?\b|\bbearer|\bcredentials\b|x-access-token|\breq(?:uest)?\b")
_IDENTITY = re.compile(r"\.(?:sub|user_?[iI]d|uid|role|roles|email|username|is_?[aA]dmin|scope|permissions|tenant_?[iI]d|org_?[iI]d)\b|\[\s*['\"](?:sub|user_?id|uid|role|roles|email|username|is_admin|scope)['\"]\s*\]|\.get\(\s*['\"](?:sub|user_?id|uid|role|roles|email|username|is_admin)['\"]"
                       r"|\{[^{}\n]{0,120}\b(?:sub|user_?[iI]d|uid|role|email)\b[^{}\n]{0,120}\}\s*="
                       r"|\b(?:req|request|ctx|context|locals|state|socket|g)\.(?:user|auth|session|claims|current_?[uU]ser|user_?[iI]d)\s*=(?!=)|\b(?:c|ctx|context)\.set\(\s*['\"](?:user|auth|session|claims|jwtPayload|userId)['\"]")


def _functions(src) -> list[tuple[int, int, str, str]]:
    """(start, end, parameters, name) of the functions of a file, the whole file last."""
    text, out = src.text, []
    if src.lang == "py":
        out = [(*_py_def_span(text, m), m.group(2)) for m in itertools.islice(PY_DEF.finditer(text), 1500)]
    else:
        out = [(start, end, given, name) for name, _, start, end, given in js_functions(text)]
    return [*out, (0, len(text), "", "")]


def _given_a_request(name: str, src, project) -> bool:
    """Whether another file hands this function something out of a request: readSession(req.cookies.session)."""
    if not name or project is None:
        return False
    called = re.compile(rf"(?<![\w$]){re.escape(name)}\s*\(")
    for s in project.srcs.values():
        if s is src or s.test or s.client or s.lang != src.lang or name not in s.text:
            continue
        for m in itertools.islice(called.finditer(s.text), 20):
            given = _call_args(s.text, m.end() - 1, s.lang == "py")
            word = re.match(r"\s*([\w$]+)", given)
            near = s.text[max(0, m.start() - 1500):m.start()]
            if _FROM_REQUEST.search(given) or word and re.search(rf"(?<![\w$.]){re.escape(word.group(1))}\s*(?::[^=\n]{{1,60}})?=(?![=>])[^\n]{{0,200}}(?:{_FROM_REQUEST.pattern[4:]})", near, re.I):
                return True
    return False


def _instead_of_a_check(text: str, start: int, at: int) -> bool:
    """claims = jwt.verify(…) in try, claims = jwt.decode(…) in catch: a token that failed the check is believed all the same."""
    before = text[max(start, at - 3000):at]
    if not re.search(r"\bcatch\b\s*(?:\([^()\n]{0,80}\))?\s*\{[^{}]{0,400}$|\bexcept\b[^\n]{0,120}:\s*\n(?:[^\n]{0,200}\n){0,3}[^\n]{0,200}$", before):
        return False
    to = re.search(r"([\w$.]{1,60})\s*=\s*$|\b(return)\s+$", before)
    return bool(to and re.search(rf"{re.escape(to.group(1)) + chr(92) + 's*=' if to.group(1) else 'return'}\s*(?:await\s+)?(?:[\w$]{{1,40}}\.){{0,2}}\w{{0,40}}(?:[vV]erify|decode)\w{{0,40}}\(", before[:to.start()]))


def unverified_tokens(src, out, project=None) -> None:
    """A login token read without its signature: whoever writes {"sub": "1", "role": "admin"} into one is user 1 and an administrator."""
    text = src.text
    if src.client or src.test or "decode" not in text and "unverified" not in text and "none" not in text and "None" not in text and ".split(" not in text or re.search(r"(?i)(?:^|/)(?:cli|scripts?|tools?|examples?)/", src.rel):
        return
    js = src.lang == "js"
    found: list[tuple[int, str]] = []
    if js:
        found += [(m.start(), m.group(1) or m.group(2) or "") for m in itertools.islice(_DECODES_JS.finditer(text), 20)]
        found += [(m.start(), args) for m in itertools.islice(_UNSIGNED_JS.finditer(text), 40) if _NO_ALGORITHM.search(args := _call_args(text, m.end() - 1))]
    else:
        for m in itertools.islice(_DECODES_PY.finditer(text), 40):
            args = _call_args(text, m.end() - 1, True)
            if "unverified" in m.group() or _UNSIGNED_PY.search(args):
                found.append((m.start(), args))
    for m in itertools.islice(_BY_HAND.finditer(text), 20):
        name = re.escape(m.group(1) or m.group(2))
        cut = re.search(rf"(?:\[[^\[\]\n]{{0,60}}\b{name}\b[^\[\]\n]{{0,60}}\]|(?<![\w$.]){name})\s*=\s*([\w$.]{{1,80}}(?:\[[^\[\]\n]{{1,40}}\])?)\.r?split\(\s*['\"]\.['\"]", text[max(0, m.start() - 3000):m.start()])
        if cut:
            found.append((m.start(), cut.group(1)))
    if not found:
        return
    spans = _functions(src)
    for at, args in found:
        start, end, params, called = min((s for s in spans if s[0] <= at < s[1]), key=lambda s: s[1] - s[0])
        first, last = (max(0, start - 200), end) if end - start < 40_000 else (max(0, at - 4000), at + 4000)
        around = text[first:at] + " " + text[text.find("(", at):last]  # without the name of the call itself: a verify() that takes "none" is no check
        if _VERIFIES.search(around) and not _instead_of_a_check(text, start, at) or not _IDENTITY.search(text[text.rfind("\n", 0, at) + 1:end][:6000]):
            continue
        if not js and not _instead_of_a_check(text, start, at) and any("unverified" not in m.group() and not _UNSIGNED_PY.search(a := _call_args(around, m.end() - 1, True)) and "," in a for m in _DECODES_PY.finditer(around)):
            continue  # read once to learn who issued it, then once more with the issuer's key
        name = re.match(r"[\s(]*([\w$]+)", args)
        made = re.search(rf"(?<![\w$.]){re.escape(name.group(1))}\s*(?::[^=\n]{{1,60}})?=(?![=>])\s*([^\n]{{1,300}})", around) if name else None
        given = name and re.search(rf"\b{re.escape(name.group(1))}\b", params) and not re.search(r"(?i)id_?token|access_?token", name.group(1))
        if not (_FROM_REQUEST.search(args) or made and _FROM_REQUEST.search(made.group(1)) or given and (_FROM_REQUEST.search(text) or _given_a_request(called, src, project))):
            continue  # an identity token fresh from the provider's own server needs no second look
        out.add(R_TOKEN, "high", src, at, "a login token is read without checking its signature: anybody can write one that says who they are and what role they have")
        return


# --------------------------------------------------------------------------------------------- payment events

_PAID_EVENT = re.compile(r"[\"'`](?:checkout\.session\.(?:completed|async_payment_succeeded)|payment_intent\.succeeded|invoice\.(?:paid|payment_succeeded)|charge\.succeeded|customer\.subscription\.(?:created|updated|deleted)"
                         r"|order_created|subscription_(?:created|updated|payment_success)|PAYMENT\.(?:CAPTURE|SALE)\.COMPLETED|CHECKOUT\.ORDER\.(?:APPROVED|COMPLETED)|BILLING\.SUBSCRIPTION\.\w+|transaction\.(?:completed|paid)|subscription\.(?:activated|created|charged)"
                         r"|payment\.(?:captured|succeeded|authorized)|order\.paid|PAYMENT_STATUS_CHANGED|charge\.success|payment_link\.paid)[\"'`]")


def _named_event(h):
    """The event as a constant or a key of a table of handlers that the route looks into: `if event["type"] == PAID`, `HANDLERS.get(kind)`."""
    text = h.src.text
    if not (first := _PAID_EVENT.search(text)):
        return None
    while first:
        line = text.rfind("\n", 0, first.start()) + 1
        named = next(reversed(list(itertools.islice(_KEPT.finditer(text, max(0, line - 3000), first.start()), 200))), None)
        if named and not h.start <= first.start() < h.end and re.search(rf"(?<![\w$.\"']){re.escape(named.group(1))}(?![\w$])", h.body) and _in_its_value(text, named.end(), first.start()):
            return first
        first = _PAID_EVENT.search(text, first.end())
    return None


_KEPT = re.compile(r"(?m)^(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?([A-Za-z_$][\w$]{1,60})[ \t]*(?::[^=\n]{1,120})?=(?![=>])[ \t]*")


def _in_its_value(text: str, start: int, at: int) -> bool:
    return not text[start:at].strip() or text[start:start + 1] in "{[(" and _close(text, start) > at or bool(re.match(r"(?:new\s+\w+|Object\.freeze|dict|frozenset|set|MappingProxyType|\w{1,40})\s?\(", text[start:start + 60])) and _close(text, text.index("(", start)) > at


def unsigned_events(h, out, helpers=None, others=()) -> None:
    """A route that acts on "checkout.session.completed" is a webhook, whatever its address is called."""
    from .handed import verified

    if h.src.client or h.kind != "route" or h.method == "GET" or re.search(r"(?i)webhook", (h.path or "") + " " + h.src.rel):
        return  # one that is called a webhook was looked at already
    m = _PAID_EVENT.search(h.body)
    at = h.start + m.start() if m else 0
    if not m and (m := _named_event(h)):
        at = h.start
    if not m or _says(VERIFY, h.src.text) or VERIFY.search(h.guards) or PROVIDER_CHECK.search(h.body) or helpers is not None and verified(h, helpers, list(others)):
        return
    if h.taint.source(h.body) or re.search(r"\brequest\.body\b|\breq\.body\b", h.body):
        out.add(R_PAYMENT, "high" if FULFIL.search(h.body) else "medium", h.src, at, f"{h.where} acts on payment events ({m.group()[1:-1]}) without checking the provider's signature: anyone can post a fake \"paid\"")


# --------------------------------------------------------------------------------------------- passwords

_TRIES = re.compile(r"\bcheck_password_hash\s*\(|\bbcrypt(?:js)?\.(?:compare(?:Sync)?|checkpw|verify)\s*\(|\bargon2\.(?:verify|verifySync)\s*\(|\b(?:hasher|ph|pwd_context|password_hasher|password_hash|pwd|crypt_context|crypto_context|password_context)\.verify\s*\("
                    r"|\b(?:verify|check|compare|validate|match)_?(?:the_?)?[pP]assword(?:_?[hH]ash)?\s*\(|\.check_password\s*\(|\bpassword[vV]erify\s*\(|(?<![\w.])authenticate\s*\(\s*(?:request\s*,\s*)?(?:username|email)\s*="
                    r"|(?i:\bwhere\s[^;\"`]{0,120}\b(?:password|passwd|pwd)\w{0,10}\s{0,3}=\s{0,3}(?:\?|%s|:\w|\$|@|'))")
_SIGNED_IN = re.compile(r"(?i)\b(?:current|old|existing)_?password\b|change_?password|delete_?account|confirm_?password")


def endless_logins(h, project, out) -> None:
    if h.src.client or h.kind not in ("route", "action") or h.method == "GET" or re.search(r"(?:^|/)(?:auth_?)?backends?\.py$", h.src.rel):
        return  # a backend of Django is asked by the view that signs people in, and that is where tries are counted
    m = _TRIES.search(h.body)
    if not m or _SIGNED_IN.search(h.body) or not (CODE_PATH.search((h.path or "") + " " + h.src.rel) or re.search(r"(?i)session|auth|token|account", h.path or "") or not h.path):
        return
    if limited(h, project):
        return
    out.add(R_CODE, "medium", h.src, h.start + m.start(), f"{h.where} checks a password with no limit on wrong attempts; a script can try the million most used ones")


# --------------------------------------------------------------------------------------------- guards at the mount

_INCLUDES = re.compile(r"\binclude_router\s*\(")
_APPS = re.compile(r"\b(?:FastAPI|Starlette|Litestar)\s*\(")
_DEPENDS = re.compile(r"\bdependencies\s*=\s*\[")
_USES = re.compile(r"(?<![\w$])[\w$]{1,40}\.use\s*\(")
_JS_NAMES = re.compile(r"(?:import\s{1,9}(?:\*\s{1,9}as\s{1,9})?([\w$]{1,60})?(?:\s{0,9},)?\s{0,9}(?:\{([^{}]{0,300})\}\s{0,9})?from\s{0,9}|(?:const|let|var)\s{1,9}(?:([\w$]{1,60})|\{([^{}]{0,300})\})\s{0,9}=\s{0,9}require\(\s{0,9})['\"`]([.@~#$/\w][^'\"`\n]{1,200})['\"`]")


def _py_module(name: str, src, project):
    """The file a name in `include_router(name.router)` stands for."""
    m = re.search(rf"(?m)^[ \t]*from\s+([\w.]+)\s+import\s+[^\n#]*?\b(\w+)\s+as\s+{re.escape(name)}\b", src.text) or re.search(rf"(?m)^[ \t]*from\s+([\w.]+)\s+import\s+(?:\([^)]{{0,600}}?|[^\n#]*?)\b({re.escape(name)})\b", src.text)
    if not m:
        m = re.search(rf"(?m)^[ \t]*import\s+([\w.]+)(?:\s+as\s+{re.escape(name)}\b)", src.text)
        wanted = [m.group(1).replace(".", "/")] if m else [name]
    else:
        base = m.group(1).lstrip(".").replace(".", "/")
        wanted = [posixpath.join(base, m.group(2)), base]
    for path in wanted:
        hit = [s for rel, s in project.srcs.items() if s.lang == "py" and (rel == path + ".py" or rel.endswith("/" + path + ".py") or rel.endswith("/" + path + "/__init__.py"))]
        if len(hit) == 1:
            return hit[0]
    return None


def mounted_guards(project) -> dict[str, str]:
    """What stands before every route of a file because of where its router is hung in: {file: the text of those guards}."""
    out: dict[str, str] = {}
    hung: list[tuple[str, str, str]] = []  # (the file that hangs it in, the router's file, what stands before it there)
    apps = {s.rel for s in project.srcs.values() if s.lang == "py" and _APPS.search(s.text)}
    for s in project.srcs.values():
        if s.test or s.client:
            continue
        if s.lang == "py":
            for m in itertools.islice(_APPS.finditer(s.text), 5):
                args = _call_args(s.text, m.end() - 1, True)
                if d := _DEPENDS.search(args):
                    guard = _call_args(args, d.end() - 1, True)
                    for t in project.srcs.values():
                        if t.lang == "py" and t.rel.split("/")[0] == s.rel.split("/")[0] and (t is s or t.rel not in apps):  # another app has guards of its own
                            out[t.rel] = out.get(t.rel, "") + "\n" + guard
            for m in itertools.islice(_INCLUDES.finditer(s.text), 200):
                args = _call_args(s.text, m.end() - 1, True)
                d, name = _DEPENDS.search(args), re.match(r"\s*(?:router\s*=\s*)?(\w+)(?:\.\w+)*", args)
                if d and name and (router := _py_module(name.group(1), s, project)):
                    out[router.rel] = out.get(router.rel, "") + "\n" + _call_args(args, d.end() - 1, True)
        elif s.lang == "js" and ".register(" in s.text:
            hung += _registered(s, project)
        elif s.lang == "js" and ".use(" in s.text:
            files = _imports(s.text)
            before = ""  # app.use(requireUser) stands before every router that is hung in after it
            under: list[tuple[str, str]] = []  # and app.use('/api', limiter) before every one that is hung in below /api
            for m in itertools.islice(_USES.finditer(s.text), 300):
                args = [a.strip() for a in _split_args(_call_args(s.text, m.end() - 1))]
                if not args:
                    continue
                at = args[0].strip("'\"`").rstrip("/") if args[0][:1] in "'\"`" else None
                last = re.match(r"require\(\s*['\"]([^'\"\n]{1,200})['\"]|([\w$]+)", args[-1])
                spec = last and (last.group(1) or files.get(last.group(2), ""))
                router = _resolve(s, spec, project) if spec else None
                guards = args[1 if at is not None else 0:-1]
                if router is not None and router is not s and _hung_in(router.text):
                    held = [before, *(g for path, g in under if (f"{at or ''}/").startswith(path + "/")), *guards]
                    hung.append((s.rel, router.rel, "\n".join(filter(None, held))))
                elif at is not None and len(args) > 1:
                    under.append((at, "\n".join(args[1:])))
                elif at is None and len(args) == 1 and re.fullmatch(r"[\w$.]{2,60}(?:\([^()\n]{0,200}\))?", args[0]):
                    before += "\n" + args[0]
    own = dict(out)
    for _ in range(4):  # a router inside a router: what stands before the outer one stands before the inner one
        size = sum(map(len, out.values()))
        for rel in {b for _, b, _ in hung}:
            ways = [(own.get(rel, "") + "\n" + out.get(a, "") + "\n" + g).strip("\n") for a, b, g in hung if b == rel]
            out[rel] = min(ways, key=len)  # hung in twice, it is as open as the more open of the two
        if sum(map(len, out.values())) == size:
            break
    return {rel: "\n" + g for rel, g in out.items() if g}


_SCOPED = re.compile(r"(?<![\w$])([\w$]{1,40})\s?\.\s?(register|addHook)\s?(?=\()")
_SHARED_PLUGIN = re.compile(r"\b(?:fp|fastifyPlugin|plugin)\s?\(|skip-override")


def _registered(s, project) -> list[tuple[str, str, str]]:
    """Fastify: a hook holds for everything that is registered on the same instance, and for what is registered inside that."""
    files, held, out = _imports(s.text), {}, []
    for m in itertools.islice(_SCOPED.finditer(s.text), 300):
        on, args = m.group(1), _split_args(_call_args(s.text, m.end()))
        if not args:
            continue
        if m.group(2) == "addHook":
            if len(args) > 1 and re.match(r"\s*['\"](?:onRequest|preParsing|preValidation|preHandler)['\"]", args[0]):
                held[on] = held.get(on, "") + "\n" + args[1][:3000]
            continue
        scope = re.match(r"\s{0,99}(?:async\s{0,20})?(?:function\s{0,20}[\w$]{0,80}\s{0,20})?\(?\s{0,99}([\w$]{1,40})\b[^()]{0,200}\)?\s*(?:=>|\{)", args[0])
        if scope:
            held[scope.group(1)] = held.get(on, "")
            continue
        name = re.match(r"\s*(?:import\(\s*['\"]([^'\"\n]{1,200})['\"]|require\(\s*['\"]([^'\"\n]{1,200})['\"]|([\w$]+))", args[0])
        spec = name and (name.group(1) or name.group(2) or files.get(name.group(3), ""))
        there = _resolve(s, spec, project) if spec else None
        if there is None or there is s:
            continue
        if _SHARED_PLUGIN.search(there.text) and "addHook" in there.text:
            held[on] = held.get(on, "") + "\n" + file_guards(there.text)
        out.append((s.rel, there.rel, held.get(on, "")))
    return out


def _imports(text: str) -> dict[str, str]:
    files: dict[str, str] = {}
    for m in itertools.islice(_JS_NAMES.finditer(text), 300):
        for name in [m.group(1), m.group(3), *(re.split(r"\s{1,20}as\s{1,20}|:", p)[-1].strip() for p in (m.group(2) or m.group(4) or "").split(","))]:
            if name:
                files[name] = m.group(5)
    return files


def routed_functions(project, mounted: dict[str, str]) -> dict[str, dict[str, tuple[str, str, str]]]:
    """The functions that answer routes written in another file: {file: {function: (method, path, what stands before it)}}. Of a function
    that answers several routes, the one with the least before it."""
    out: dict[str, dict[str, tuple[str, str, str]]] = {}
    for s in project.srcs.values():
        if s.test or s.client or s.lang != "js":
            continue
        files = None
        for m in itertools.islice(JS_ROUTE.finditer(s.text), 1000):
            args = _split_args(_call_args(s.text, s.text.find("(", m.start(2))))
            if len(args) < 2 or "=>" in args[-1] or "function" in args[-1]:
                continue
            words = re.findall(r"[A-Za-z_$][\w$]*(?:\.[\w$]+)*", args[-1])  # login, users.remove, asyncHandler(users.remove)
            if not words:
                continue
            files = _imports(s.text) if files is None else files
            first, _, rest = words[-1].partition(".")
            there = _resolve(s, files[first], project) if first in files else None
            if there is None:
                continue
            guards = "\n".join([*args[1:-1], *(g.group(1) for g in itertools.islice(JS_FILE_GUARD.finditer(s.text), 50)), mounted.get(s.rel, "")])
            real = re.search(rf"\b([\w$]{{1,80}})\s*(?:as\s+|:\s*){re.escape(first)}\b", s.text[:m.start()]) if not rest else None
            name = rest.split(".")[-1] if rest else real.group(1) if real else first
            known = out.setdefault(there.rel, {})
            method = {"del": "DELETE", "all": "ANY"}.get(m.group(2), m.group(2).upper())
            if name not in known or len(guards) < len(known[name][2]):
                known[name] = (method, m.group(4), guards)
    return out


def _hung_in(text: str) -> bool:
    return bool(re.search(r"\bRouter\s*\(|\bnew\s+(?:Hono|Elysia|Router)\b", text))


def view_paths(project) -> dict[str, str]:
    """Django: the address of each view, from the urls.py files."""
    out: dict[str, str] = {}
    for rel, s in project.srcs.items():
        if s.lang == "py" and posixpath.basename(rel) == "urls.py":
            for m in itertools.islice(re.finditer(r"\b(?:re_)?path\(\s*r?['\"]([^'\"\n]{0,200})['\"]\s*,\s*(?:\w+\.)*(\w+)(?:\.as_view\()?", s.text), 1000):
                if m.group(2) != "include":
                    out[m.group(2)] = "/" + m.group(1).lstrip("^/").rstrip("$")
    return out

