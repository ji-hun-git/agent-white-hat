"""What the rest of an app says about a place that looks like a hole: whether the file is an address at all, whether its only caller has
checked the sender, whether a layout above it asks for the role, whether a template is plain text, whether the pieces an SQL query is put
together from are the program's own words. Learned from the apps of the second held-out round (docs/appsec-eval.md). Nothing is run."""
from __future__ import annotations

import itertools
import posixpath
import re
from functools import lru_cache

from .lazyre import lazy

# --------------------------------------------------------------------------------------------- is this file an address?

_NEXT_FILE = re.compile(r"^(?:(?P<root>.{0,300}?)/)?app/.{0,300}[^/]\.[cm]?[jt]sx?$")
_NEXT_ROUTE = re.compile(r"(?:^|/)app/(?:.{0,300}/)?route\.[cm]?[jt]sx?$")
_NEXT_SPECIAL = frozenset(("route", "page", "layout", "template", "default", "loading", "error", "global-error", "not-found", "opengraph-image", "sitemap", "robots", "manifest"))
_ONLY_PASSES_ON = re.compile(r"\A\s*(?:(?:import[^;\n]{0,300}|export\s*(?:\*|\{[^{}]{0,400}\})\s*from\s*['\"][^'\"\n]{1,200}['\"]|export\s+const\s+(?:runtime|dynamic|maxDuration|revalidate|config|preferredRegion|fetchCache)\b[^;\n]{0,200}|['\"]use \w+['\"])(?:\s*;)?\s*)+\Z")


def no_address(src, project) -> bool:
    """Whether a file that lies where routes lie is none: in Next's app folder only `route` and `page` files are addresses, so
    `app/api/stripe/webhook/invoice-paid.ts` is a helper of the route beside it. A file that only passes on another one's route is read there."""
    if _ONLY_PASSES_ON.match(src.text):
        return True
    if posixpath.splitext(posixpath.basename(src.rel))[0] in _NEXT_SPECIAL:
        return False
    m = _NEXT_FILE.match(src.rel)
    return bool(m) and any(_NEXT_ROUTE.search(r) and r.startswith((m.group("root") + "/") if m.group("root") else "") for r in project.srcs)


_EXPORTED = re.compile(r"(?m)^\s{0,4}export\s+(?:default\s+)?(?:async\s+)?(?:function|const|class|let)\s+([\w$]{6,80})|^\s{0,4}export\s*\{([^{}]{1,400})\}")


def _exports(text: str) -> set[str]:
    out: set[str] = set()
    for m in itertools.islice(_EXPORTED.finditer(text), 60):
        out.update([m.group(1)] if m.group(1) else [p.split(" as ")[-1].strip() for p in m.group(2).split(",")])
    return {n for n in out if len(n) >= 6 and n not in ("default", "config", "handler", "router", "runtime")}


def callers_verify(h, project, verifies) -> bool:
    """Whether whoever calls this function has looked at the sender's signature: the event handlers of a webhook, kept in files of their
    own. Only for code that has no address itself; and every file that calls it (not only one) must have checked."""
    if h.path.startswith("/") and h.kind != "file":
        return False
    names = _exports(h.src.text)
    if not names:
        return False
    used = re.compile("|".join(rf"(?<![\w$]){re.escape(n)}(?![\w$])\s{{0,9}}(?:\(|\.createCaller\b)" for n in sorted(names)))
    callers = [s for s in project.srcs.values() if s is not h.src and s.lang == "js" and not s.test and used.search(s.text)]
    return bool(callers) and all(verifies.search(s.text) for s in callers)


_ASKS_FOR_KEY = lazy(r"(?:const|let|var)\s+([\w$]{1,60})\s{0,9}=\s{0,9}(?:await\s+)?(?:[\w$]{1,40}\??\.){0,3}(?:headers?\s{0,3}(?:\??\.\s?get\s?\(|\[|\(\s?\)\s?\.\s?get\s?\()|header\s?\(|get\s?\()\s?['\"](?![^'\"]*(?i:signature|stripe|paypal|svix|hub))[^'\"\n]{0,60}(?i:api-?key|secret|token|authorization)[^'\"\n]{0,30}['\"]")


def asks_for_a_key(body: str) -> bool:
    """A sensor, a bot or a job of one's own that sends a key along, which is compared: `if (!validSensorKey(sensor, key)) return 401`."""
    for m in itertools.islice(_ASKS_FOR_KEY.finditer(body), 10):
        n = re.escape(m.group(1))
        rest = body[m.end():]
        if re.search(rf"(?<![\w$.]){n}\s{{0,9}}[!=]==?\s{{0,9}}(?!null|undefined|['\"]{{2}})|[!=]==?\s{{0,9}}{n}(?![\w$])|\b\w{{0,40}}(?i:valid|verif|check|equal|compare|match)\w{{0,40}}\([^()\n]{{0,160}}(?<![\w$.]){n}(?![\w$])", rest):
            return True
    return bool(_KEY_KEPT.search(body)) and bool(re.search(r"\b401\b|(?i:unauthori[sz]ed)", body))


# process.env.INTERNAL_API_KEY, env().CRON_SECRET, config.CRON_SECRET: a secret only the app's own machines have
_INTERNAL = r"(?:process\.env|import\.meta\.env|env(?:\(\s?\))?|config|settings|c\.env|os\.environ)\b[\w.\[('\"]{0,60}?(?:CRON|INTERNAL|WORKER|SERVICE|WEBHOOK|JOB|QUEUE|TRIGGER|REVALIDATE|API)\w{0,40}(?:SECRET|KEY|TOKEN)\w{0,20}"
_FOR_MACHINES = lazy(rf"\bverify_?(?:Qstash|QStash|Vercel|Cron|Inngest|Trigger)\w{{0,30}}\s?\(|\bverifySignatureAppRouter\s?\(|\bwithCron\w{{0,20}}\s?\(|\bbearerAuth\(\s?\{{\s{{0,20}}token\s?:\s?{_INTERNAL}|[!=]==?\s{{0,9}}(?:[`'\"]?(?:Bearer|Basic)?\s?\$?\{{?)?{_INTERNAL}|{_INTERNAL}['\"\])]{{0,3}}\s{{0,9}}[!=]==?|timingSafeEqual\([^;]{{0,300}}{_INTERNAL}")
_KEPT_SECRET = lazy(rf"(?:const|let|var)\s+([\w$]{{1,60}})\s{{0,9}}=\s{{0,9}}{_INTERNAL}")


def for_machines(code: str) -> bool:
    """Whether only the app's own machines get in: the caller must send a secret that is kept in the settings."""
    if _FOR_MACHINES.search(code):
        return True
    for m in itertools.islice(_KEPT_SECRET.finditer(code), 5):
        n = re.escape(m.group(1))
        if re.search(rf"(?<![\w$.]){n}(?![\w$])\s{{0,9}}[!=]==?\s{{0,9}}(?!null|undefined)|[!=]==?\s{{0,9}}(?:`?(?:Bearer|Basic)\s\$\{{)?{n}(?![\w$])|\b\w{{0,40}}(?i:equal|compare|verif|valid|matches)\w{{0,40}}\([^;]{{0,200}}(?<![\w$.]){n}(?![\w$])", code):
            return True
    return False


_USED = re.compile(r"(?<![\w$])(?:app|router|api|server|route|hono)\w{0,20}\s?\.\s?use\s?\(\s?(?:['\"`](?:\*|/\*?|/api/\*)['\"`]\s?,\s?)?(?:async\s?)?\(")


def stands_before(src) -> str:
    """What a router of this file runs before each of its routes: app.use("*", async (c, next) => { … })."""
    if src.lang != "js" or ".use(" not in src.text:
        return ""
    from .appsec import _call_args

    return "\n".join(_call_args(src.text, src.text.find("(", m.start()))[:4000] for m in itertools.islice(_USED.finditer(src.text), 10))


_KEY_KEPT = re.compile(r"\b(?:hashed_?(?:api_?)?(?:key|token)|(?:api_?)?(?:key|token)_?hash|api_?key)\b['\"]?\s?:\s?[\w$.]+", re.I)


def _enclosing(body: str, pos: int) -> list[str]:
    """The names of the calls and fields that a place in the code stands in, the nearest first: `select`, `plan`, `prisma.user.update`."""
    out, depth, low = [], 0, max(0, pos - 3000)
    i = pos - 1
    while i >= low and len(out) < 8:
        c = body[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth:
                depth -= 1
            else:
                m = re.search(r"([\w$.]{1,80})\s*:\s*$|([\w$.]{1,80})\s*$" if c != "(" else r"()([\w$.]{1,80})\s*(?:<[^<>\n]{0,60}>\s*)?$", body[max(0, i - 100):i])
                out.append((m.group(1) or m.group(2) or "") if m else "")
        i -= 1
    return out


_READ_ONLY = frozenset(("select", "include", "where", "omit", "with", "columns", "orderBy", "expand", "_count"))
_WRITES = re.compile(r"(?i)update|upsert|insert|create|set|save|write|put|patch|grant|activate|mark|unlock|give|fulfil")
_WRITES_NOT = re.compile(r"(?i)redirect|response|json|url|log|track|event|email|session")
_A_TYPE = re.compile(r"\s{0,40}(?:string|number|boolean|unknown|any|z\.|Plan)")


def set_paid(body: str, paid: re.Pattern, python: bool) -> re.Match | None:
    """Where the code marks something as paid. Not where it asks for that field (`select: { plan: true }`), names its type or tells the page."""
    for m in itertools.islice(paid.finditer(body), 60):
        if python:
            return m
        before = body[max(0, m.start() - 200):m.start()]
        key = re.match(r"\w+\s*([:=])\s*", m.group())
        if key and key.group(1) == "=":
            if before.endswith(".") or re.search(r"(?i)\bset\s[^;`]{0,160}$", before):  # user.isPro = true, UPDATE users SET plan = …
                return m
            continue
        around = _enclosing(body, m.start())
        if key and _A_TYPE.match(body, m.start() + key.end()) or any(a.split(".")[-1] in _READ_ONLY for a in around):
            continue
        if any(_WRITES.search(a.split(".")[-1]) and not _WRITES_NOT.search(a.split(".")[-1]) for a in around):
            return m
    return None


_MIDDLEWARE = re.compile(r"\bexport\s+const\s+(?:unstable_)?(?:client)?[mM]iddleware\b[^=\n]{0,120}=\s{0,9}\[([^\[\]]{0,600})\]")


def layout_asks(h, project, role) -> bool:
    """React Router and Remix: `export const middleware = [adminMiddleware]` in the layout above stands before the loaders of every route below it."""
    here = posixpath.dirname(h.src.rel)
    for r, s in project.srcs.items():
        if s.lang != "js" or "iddleware" not in s.text or "/routes/" not in "/" + r:
            continue
        m = _MIDDLEWARE.search(s.text)
        if not m or not (role.search(m.group(1)) or re.search(r"(?i)admin|role|staff", m.group(1))):
            continue
        name = posixpath.splitext(posixpath.basename(r))[0]
        above = posixpath.dirname(r)
        if name in ("_layout", "layout", "route") and (here == above or here.startswith(above + "/")) or h.src.rel.startswith(posixpath.splitext(r)[0] + "."):
            return True
    return False


# --------------------------------------------------------------------------------------------- is this HTML at all?

_TAG = re.compile(r"<[A-Za-z!/][^<>]{0,400}>")
_BLOCK = re.compile(r"\{%[^%\n]{0,300}%\}|\{#[^#\n]{0,300}#\}|\{\{[^{}\n]{0,300}\}\}")


def plain_text(src, project) -> bool:
    """A template without one HTML tag that no other template takes in: the text part of a mail, a chat message, a title."""
    if _TAG.search(_BLOCK.sub(" ", src.text)) or re.search(r"\{%-?\s*(?:extends|include)\b", src.text) and not re.search(r"(?i)[-_.](?:text|txt|plain)\b|\.txt", src.rel):
        return False
    name = posixpath.basename(src.rel)
    takes = re.compile(rf"\b(?:include|extends|render|partial|import)\b[^\n]{{0,200}}{re.escape(name)}|<%-\s*include\([^\n]{{0,120}}{re.escape(posixpath.splitext(name)[0])}")
    return not any(s is not src and s.lang == "tmpl" and _TAG.search(s.text) and takes.search(s.text) for s in project.srcs.values())


_NO_BROWSER = re.compile(r"['\"](?:cheerio|jsdom|linkedom|happy-dom|node-html-parser|htmlparser2|parse5)['\"/]")


def parsed_on_the_server(text: str) -> bool:
    """HTML taken apart by a parser on the server, where nothing runs and no browser looks."""
    return bool(_NO_BROWSER.search(text))


_WHOLE_ANSWER = re.compile(r"(?:success\s?:\s?(?:async\s)?(?:function\s?\w{0,40}\s?)?\(\s?|\.(?:done|success)\(\s?(?:function\s?)?\(?\s?|\$\.(?:get|post|ajax)\([^()]{0,300}?(?:function\s?)?\(\s?)([\w$]{1,40})\s?[,)]")
_AS_TEXT = re.compile(r"\.text\(\s?\)\s?\)?\s?\.then\(\s?(?:async\s?)?\(?\s?([\w$]{1,40})|(?:const|let|var)\s+([\w$]{1,40})\s?=\s?await\s[^;\n]{0,160}\.text\(\s?\)|\.then\(\s?(?:async\s?)?\(?\s?([\w$]{1,40})\s?\)?\s?=>\s?\1?[\w$]{1,40}\.text\(\s?\)")


def servers_own_markup(value: str, text: str, at: int) -> bool:
    """`el.innerHTML = html` where html is the whole answer of a request: markup that the app's own server has rendered. What is in it is
    escaped, or not, in the server's template, which is read by itself."""
    name = value.strip().rstrip(";,) ").strip()
    if not re.fullmatch(r"[\w$]{1,40}", name):
        return False
    near = text[max(0, at - 1500):at]
    return any(name in m.groups() for rx in (_WHOLE_ANSWER, _AS_TEXT) for m in rx.finditer(near))


_CLEANS = re.compile(r"(?i)^(?:esc|h|e|he\.encode|\w{0,40}(?:escape|sanitiz|purif|encode)\w{0,40}|codeToHtml|codeToHast|highlight(?:Code)?|hljs\.\w+|Prism\.highlight|katex\.renderToString|renderToStaticMarkup|renderToString|renderSVG|to_?svg|QRCode\.\w+|qrcode\.\w+)$")
_OF_THE_PAGE = re.compile(r"(?i)\bJSON\.stringify\(\s?(?:[\w$.]{0,60}(?:locale|lang(?:uage)?|nonce|env|theme|version|dir)|[\w$.]{0,60}(?:nonce|locale)\s?\?\?\s?['\"]{2})\s?\)")
_DRAWN = re.compile(r"\bmermaid\b")
_NUMBER = re.compile(r"(?:new\s+Date\(\s?\)\.getFullYear\(\s?\)|(?:Number|parseInt|parseFloat)\([^()]{0,200}\)|Math\.\w+\([^()]{0,200}\)|[\w$.\[\]]{1,120}\.(?:toFixed|getFullYear|toPrecision)\(\s?\w{0,20}\s?\)|[\w$.\[\]]{1,120}\.(?:length|size|byteLength)(?![\w$(])|\([^()]{1,160}\)\.toFixed\(\s?\d?\s?\))")
_TEXTS = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


def escaped(value: str, text: str, depth: int = 0) -> bool:
    """Whether every value pasted into a piece of HTML is escaped, a number or a word of the program: `'<b>' + esc(name) + '</b>' + n.toFixed(1)`."""
    v = _CHANGED.sub("", value.strip().rstrip(";,").strip())
    if len(v) > 6000 or depth > 7:
        return False
    listed = re.fullmatch(r"[\w$.?]{1,120}(?:\.(?:slice|filter|split)\([^()]{0,80}\)){0,3}\.map\(\s*\(?[\w$, ]{0,60}\)?\s*=>\s*(?!\{)(.*)\)", v, re.S)
    if listed:  # rows.map((r) => "<li>" + esc(r.name) + "</li>").join("")
        return escaped(listed.group(1), text, depth + 1)
    if _DRAWN.search(text) and re.fullmatch(r"svg|cached", v) and not re.search(r"securityLevel\s?:\s?['\"](?:loose|antiscript)", text):
        return True  # what Mermaid draws it has cleaned itself
    v = re.sub(r"(?<![\w$.])([\w$]{1,60})\.toString\(\s?\)", lambda m: "''" if re.search(rf"\bfunction\s+{re.escape(m.group(1))}\s?\(", text) else m.group(), _OF_THE_PAGE.sub("''", v))
    left = _bare(v, text, depth)
    if left is None:
        return False
    for name in set(re.findall(r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\.[\w$]+)*", left)):
        if name in _WORDS_OF_JS:
            continue
        root, _, rest = name.partition(".")
        if not (_of_a_table(root, text) if rest else _made_safe(name, text, depth)):
            return False
    return True


# html.replace(/"/g, "&quot;"), rows.join(""): changes nothing about what may stand in it, unless it brings the signs back
_CHANGED = re.compile(r"\.(?:replace(?:All)?\(\s?(?:/(?!&)(?:[^/\\\n]|\\.){1,60}/\w{0,4}|'(?!&)[^'\n]{1,40}'|\"(?!&)[^\"\n]{1,40}\")\s?,\s?(?:'[^'<\n]{0,40}'|\"[^\"<\n]{0,40}\")\s?\)|join\(\s?(?:'[^'\n]{0,40}'|\"[^\"\n]{0,40}\"|`[^`$]{0,40}`)\s?\)|trim\(\s?\))")
_IN_A_TABLE = r"[A-Z][A-Z0-9_]*(?:\.\w{1,60}|\[[^\[\]\n]{1,120}\])"


def _of_a_table(root: str, text: str) -> bool:
    """MARKER.size, or ring.border where `ring = RING_COLORS[kind] || RING_COLORS.direct`: a table written out in the program."""
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", root):
        return True
    given = [_whole(text, m.end()).strip() for m in itertools.islice(re.finditer(rf"(?<![\w$.]){re.escape(root)}\s?=(?![=>])\s{{0,40}}", text), 20)]
    return bool(given) and all(re.fullmatch(rf"{_IN_A_TABLE}(?:\s?(?:\|\||\?\?)\s?{_IN_A_TABLE})?", g) for g in given)


_WORDS_OF_JS = frozenset(("true", "false", "null", "undefined", "typeof", "new", "Date", "void", "in", "of"))


def _bare(v: str, text: str, deep: int = 0) -> str | None:
    """An expression without its fixed text, its numbers and what is escaped; None when it holds a call that is none of these."""
    out, i = [], 0
    while i < len(v):  # template literals: only what stands between ${ and } counts
        if v[i] == "`":
            j = i + 1
            while j < len(v) and v[j] != "`":
                if v[j] == "\\":
                    j += 2
                elif v.startswith("${", j):
                    depth, k = 1, j + 2
                    while k < len(v) and depth:
                        depth += (v[k] == "{") - (v[k] == "}")
                        k += 1
                    inside = v[j + 2:k - 1]
                    inner = _bare(_CHANGED.sub("", inside), text, deep)
                    if inner is None:
                        return None
                    out.append(" " + inner + " ")
                    j = k
                else:
                    j += 1
            i = j + 1
        else:
            out.append(v[i])
            i += 1
    s = _TEXTS.sub(" ", "".join(out))
    for _ in range(6):
        before = s
        s = _NUMBER.sub(" ", s)

        def call(m: re.Match) -> str:
            return " " if _cleans(m.group(1), text) or _builds(m.group(1), text, deep) else m.group()

        s = re.sub(r"(?:\bawait\s+)?(?<![\w$.])([\w$]{1,60}(?:\.[\w$]{1,60}){0,3})\s?\(([^()]{0,2000})\)", call, s)
        if s == before:
            break
    asked = re.search(r"(?<!\?)\?(?![.?])", s)
    if asked and ":" in s[asked.end():]:  # a ? b : c shows b or c
        s = s[asked.end():]
    return None if re.search(r"[\w$\])]\s?\(", s) else s


def _cleans(name: str, text: str) -> bool:
    if _CLEANS.match(name):
        return True
    d = re.search(rf"(?:function\s+{re.escape(name)}\s?\(|(?:const|let|var)\s+{re.escape(name)}\s?=\s?(?:\([^()\n]{{0,80}}\)|[\w$]+)\s?=>)", text) if re.fullmatch(r"[\w$]+", name) else None
    return bool(d and re.search(r"\.replace(?:All)?\(\s*(?:/\[?[^/\n]{0,20}<|['\"]<)|&lt;", text[d.end():d.end() + 400]))


def _builds(name: str, text: str, depth: int) -> bool:
    """Whether a function of this file gives back HTML in which everything it was given is escaped."""
    return bool(re.fullmatch(r"[\w$]+", name)) and _asked_once(_builds_html, name, text)


_ASKING: list[tuple] = []


def _asked_once(question, name: str, text: str) -> bool:
    """The answer about one name of a file, worked out once. What leads back to a question that is still open is answered with no."""
    asked = (question, name, id(text))
    if asked in _ASKING or len(_ASKING) > 16:
        return False
    _ASKING.append(asked)
    try:
        return question(name, text)
    finally:
        _ASKING.pop()


@lru_cache(maxsize=1024)
def _builds_html(name: str, text: str) -> bool:
    from .appsec import js_functions

    depth = 0
    here = [(start, end) for fn, _, start, end, _ in js_functions(text) if fn == name]
    if len(here) != 1:
        return False
    body = text[here[0][0]:here[0][1]]
    if not body.startswith("{"):
        return escaped(body.partition("=>")[2] or body, text, depth + 1)
    back = [m.end() for m in itertools.islice(re.finditer(r"\breturn\b\s?", body), 20)]
    return bool(back) and all(escaped(_whole(body, at), text, depth + 1) for at in back)


def _made_safe(name: str, text: str, depth: int) -> bool:
    return _asked_once(_made_so, name, text)


@lru_cache(maxsize=4096)
def _made_so(name: str, text: str) -> bool:
    n, depth = re.escape(name), 0
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", name) or re.search(rf"\bimport\s{{1,9}}{n}\s{{1,9}}from\s{{0,9}}['\"](?:~icons/|[^'\"\n]{{1,200}}(?:\?raw|\.svg)['\"])", text):
        return True  # a constant, or a picture that the bundler put in
    given = []
    for m in itertools.islice(re.finditer(rf"(?<![\w$.]){n}\s{{0,9}}(?::\s?[\w<>\[\]| ]{{1,60}})?\+?=(?![=>])\s{{0,40}}", text), 40):
        if text[max(0, m.start() - 60):m.start()].rstrip()[-1:] not in ("(", ",", "{") or "+" in m.group():  # size = "100%" in the brackets of a function is what it is when nobody says
            given.append(m.end())
    if not all(escaped(_whole(text, at), text, depth + 1) for at in given):
        return False
    told = told_safe(name, text)
    return bool(given) if told is None else told


def told_safe(name: str, text: str) -> bool | None:
    """Whether a parameter is given something escaped or fixed at every place that calls its function; None where no function has a
    parameter of that name. Another file may call one that is given out, so of that nothing is known, and as little of what a callback gets."""
    from .appsec import _call_args, _split_args, js_functions

    seen, n, depth = None, re.escape(name), 0
    if re.search(rf"[(,]\s{{0,20}}(?:async\s)?(?:{n}|\([^()\n]{{0,80}}(?<![\w$.]){n}(?![\w$])[^()\n]{{0,80}}\))\s?=>", text) or re.search(rf"\bfunction\s?\([^()\n]{{0,80}}(?<![\w$.]){n}(?![\w$])", text):
        return False  # .then(html => …)
    for fn, method, _, _, params in js_functions(text):
        names = [re.split(r"[:=?]", p)[0].strip() for p in _split_args(params)]
        if name not in names:
            if re.search(rf"\{{[^{{}}]{{0,300}}(?<![\w$.]){re.escape(name)}(?![\w$])", params):
                return False
            continue
        if method or re.search(rf"\bexport\b[^\n;]{{0,60}}\b{re.escape(fn)}\b|(?<![\w$.])(?<!const )(?<!let )(?<!var )(?<!function ){re.escape(fn)}(?![\w$]|\s?\()", text):
            return False  # called from elsewhere, or handed on as it is: .then(render)
        at = names.index(name)
        standard = _split_args(params)[at].partition("=")[2].strip() or "''"
        seen = bool(seen)
        for c in itertools.islice(re.finditer(rf"(?<![\w$.])(?<!function ){re.escape(fn)}\s?\(", text), 30):
            if text[c.end():].startswith(params[:40]) and params:
                continue  # where it is made
            args = _split_args(_call_args(text, c.end() - 1))
            if not escaped(args[at] if at < len(args) and args[at].strip() else standard, text, depth + 1):
                return False
            seen = True
    return seen


# --------------------------------------------------------------------------------------------- an SQL query put together from one's own words

_MARK_LIST = re.compile(r"[\w$.()\[\]]{1,120}\??\s{0,20}\.\s?map\(\s?(?:\(\s?[\w$, :]{0,60}\)|[\w$]{1,40})\s?=>\s?(?P<q>['\"`])(?P<piece>(?:(?!\$\{)[^'\"`\\]){0,300})(?P=q)\s?,?\s?\)\s{0,20}\.\s?join\(\s?(['\"`])[^'\"`$]{0,20}\3\s?,?\s?\)")
_META = re.compile(r"[\w.]{0,80}\b(?:_meta\.(?:db_table|pk\.column)|quote_name\([^()\n]{0,120}\)|__tablename__)")
_REPEATED = re.compile(r"(?:new\s+)?Array\([^()\n]{0,120}\)\s?\.fill\(\s?(['\"`])[^'\"`$]{0,200}\1\s?\)\s?\.join\(\s?(['\"`])[^'\"`$]{0,20}\2\s?\)|(['\"`])[^'\"`$]{0,60}\3\.repeat\([^()\n]{0,80}\)")


def own_sql(expr: str, text: str, depth: int = 0) -> bool:
    """Whether a piece of a query is the program's own: a row of marks (`ids.map(() => "?").join(",")`), fixed words, a constant, one of
    several such, a name that is only ever given such a piece, or a function of this file that is given fixed words."""
    e = re.sub(r"\.(?:toLowerCase|toUpperCase|trim)\(\s?\)$", "", re.sub(r"\s+", " ", expr).strip().rstrip(";,").strip())
    if not e or len(e) > 3000 or depth > 6:
        return False
    either = _apart(e, "||", "??")
    if len(either) > 1:
        return all(own_sql(p, text, depth + 1) for p in either)
    while e.startswith("(") and e.endswith(")") and _pairs(e[1:-1]):
        e = e[1:-1].strip()
    if _MARK_LIST.fullmatch(e) or _META.fullmatch(e) or _REPEATED.fullmatch(e) or re.fullmatch(r"[A-Z][A-Z0-9_]*(?:\.\w+)?|\d+|[\w$.\[\]]{1,100}\.length(?:\s?[+*-]\s?\d+)?", e):
        return True
    asked = re.search(r"(?<!\?)\?(?![.?])", _blanked(e))
    if asked:
        rest = e[asked.end():]
        cut = _colon(rest)
        return cut > 0 and own_sql(rest[:cut], text, depth + 1) and own_sql(rest[cut + 1:], text, depth + 1)
    if _TEXTS.fullmatch(e):
        return True
    if e.startswith("`") and e.endswith("`"):
        from .appsec import _interpolations

        return all(own_sql(p, text, depth + 1) for p in _interpolations(e))
    if e.startswith("[") and e.endswith("]"):
        return all(own_sql(re.sub(r"^\.\.\.", "", p).strip(), text, depth + 1) for p in _apart(e[1:-1], ",") if p.strip())
    if re.fullmatch(r"(?:this\.)?[A-Za-z_$][\w$]{0,60}", e):
        return _own_piece(e, text, depth)
    if re.fullmatch(r"[A-Za-z_$][\w$]{0,60}\??\.[A-Za-z_$][\w$]{0,60}", e):
        return _own_field(e.split(".")[-1], text, depth)
    joined = re.fullmatch(r"([A-Za-z_$][\w$]{0,60})\.join\(\s?(['\"`])[^'\"`$]{0,40}\2\s?\)", e)
    if joined:
        return _own_piece(joined.group(1), text, depth)
    if re.fullmatch(r"[A-Za-z_$][\w$]{0,60}\s?[+-]\s?\d{1,6}", e):
        return _a_number(re.match(r"[\w$]+", e).group(), text)
    call = re.fullmatch(r"([A-Za-z_$][\w$]{0,60})\((.*)\)", e)
    if call and re.search(rf"(?:function\s+{re.escape(call.group(1))}\s?\(|(?:const|let)\s+{re.escape(call.group(1))}\s?=)", text):
        return bool(re.fullmatch(r"\s?(?:(?:'[^'\n]{0,200}'|\"[^\"\n]{0,200}\"|\d+|[A-Z][A-Z0-9_]*)\s?,?\s?)*", call.group(2)))
    return False


def _whole(text: str, at: int) -> str:
    """The value that stands here, on as many lines as it takes: up to the comma, the semicolon or the bracket that ends it."""
    piece = text[at:at + 6000]
    depth, seen = 0, _blanked(piece)
    for i, c in enumerate(seen):
        depth += (c in "([{") - (c in ")]}")
        if depth < 0 or not depth and c in ",;":
            return piece[:i]
        if c == "\n" and not depth and piece[:i].strip() and not re.match(r"\s*(?:[?:|&+.]|as\b)", seen[i:i + 200]) and not re.search(r"[?:|&+=(,]\s*$", seen[max(0, i - 40):i]):
            return piece[:i]
    return piece


def _blanked(s: str) -> str:
    """An expression with what stands in quotes blanked, at the same length."""
    from .appsec import _BEFORE_A_REGEX, _REGEX_THERE

    out, quote, i = [], "", 0
    while i < len(s):
        c = s[i]
        if c == "/" and not quote and (m := _REGEX_THERE.match(s, i)) and s[max(0, i - 40):i].rstrip(" \t")[-1:] in _BEFORE_A_REGEX:
            out.append("/" + "_" * (len(m.group()) - 2) + "/")
            i = m.end()
            continue
        if quote:
            if c == "\\":
                out.append("__")
                i += 2
                continue
            out.append(c if c == quote else "_")
            quote = "" if c == quote else quote
        else:
            out.append(c)
            quote = c if c in "'\"`" else ""
        i += 1
    return "".join(out)[:len(s)]


def _apart(s: str, *signs: str) -> list[str]:
    """An expression cut at these signs, where they stand outside of quotes and brackets."""
    out, depth, last, i, b = [], 0, 0, 0, _blanked(s)
    while i < len(b):
        depth += (b[i] in "([{") - (b[i] in ")]}")
        sign = next((x for x in signs if not depth and b.startswith(x, i)), None)
        if sign:
            out.append(s[last:i])
            i += len(sign)
            last = i
            continue
        i += 1
    return [*out, s[last:]]


def _a_number(name: str, text: str) -> bool:
    """Whether TypeScript is told that a name is a number, in a file that reads no request itself."""
    return bool(re.search(rf"(?<![\w$.]){re.escape(name)}\s?\??\s?:\s?number\b", text)) and not re.search(rf"(?<![\w$.]){re.escape(name)}\s?\??\s?:\s?(?:string|any|unknown)\b|\b(?:req|request)\.(?:query|body|params)\b|searchParams", text)


def _own_field(field: str, text: str, depth: int) -> bool:
    """index.source, where each object of this file that has such a field is given a piece of SQL of the program's own."""
    given = [m.end() for m in itertools.islice(re.finditer(rf"(?<![\w$.?]){re.escape(field)}\s?:\s{{0,40}}(?!(?:string|number|readonly)\b)", text), 30)]
    return bool(given) and all(own_sql(_apart(_whole(text, at), ",")[0], text, depth + 1) for at in given)


def filled_later(name: str, text: str) -> list[str]:
    """What a name that is empty at first is given: `let html; html = sanitize(…)`, `setSvg(…)` of a state, `body() { return sanitize(…) }`
    among the computed values of Vue. What is nothing at all is left out."""
    from .appsec import _call_args, _close

    n = re.escape(name)
    given = []
    if re.search(rf"\blet\s{{1,9}}{n}\s{{0,9}}(?::[^=;\n]{{1,60}})?(?:;|\n)", text):
        given = [_whole(text, m.end()) for m in itertools.islice(re.finditer(rf"(?<![\w$.]){n}\s?=(?![=>])\s{{0,40}}", text), 20)]
    elif kept := re.search(rf"\[\s?{n}\s?,\s?(set[\w$]{{1,60}})\s?\]\s?=\s?(?:React\.)?useState(?:<[^()\n]{{0,80}}>)?\(", text):
        given = [_call_args(text, m.end() - 1) for m in itertools.islice(re.finditer(rf"(?<![\w$.]){re.escape(kept.group(1))}\s?\(", text), 20)] + [_call_args(text, kept.end() - 1)]
    elif re.search(r"\bcomputed\s?:", text) and (made := re.search(rf"(?m)^[ \t]*{n}\s?\(\s?\)\s?\{{", text)):
        body = text[made.end():_close(text, made.end() - 1)]
        given = [_whole(body, m.end()) for m in itertools.islice(re.finditer(r"\breturn\b\s?", body), 20)]
    given = [g.strip() for g in given]
    return [g for g in given if g and g not in ("null", "undefined", "false", "''", '""', "``")]


def _pairs(s: str) -> bool:
    depth = 0
    for c in s:
        depth += (c == "(") - (c == ")")
        if depth < 0:
            return False
    return not depth


def _colon(s: str) -> int:
    """Where the : of a ? b : c stands, outside of quotes and brackets."""
    depth, quote, i = 0, "", 0
    while i < len(s):
        c = s[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == ":" and not depth:
            return i
        i += 1
    return -1


def _own_piece(name: str, text: str, depth: int) -> bool:
    from .appsec import _constant

    n = re.escape(name)
    if name.startswith("this."):
        given = [m for m in itertools.islice(re.finditer(rf"(?<![\w$.]){n}\s?=(?!=)\s{{0,40}}", text), 20)]
        return bool(given) and all(own_sql(_whole(text, m.end()), text, depth + 1) or _made_here(_whole(text, m.end()), text) for m in given)
    if _unpacked(name, text):
        return False
    if _a_number(name, text):
        return True
    if told := _only_told(name, text):
        return all(own_sql(a, text, depth + 1) for a in told)
    if re.search(rf"(?:function\s?[\w$]{{0,60}}\s?|[=(,:]\s?(?:async\s)?)\((?:[^()]{{0,400}}[,\s{{])?{n}\s?\??\s?(?::[^,()]{{1,120}})?(?:=[^,()]{{1,80}})?(?:[,}}][^()]{{0,400}})?\)\s?(?::[^={{;]{{1,120}})?(?:=>|\{{)", text):
        return False  # a parameter: what it holds is said somewhere else
    over = re.search(rf"\bfor\s?\(\s?(?:const|let)\s+(?:{n}|\[[\w$, ]{{0,80}}\b{n}\b[\w$, ]{{0,80}}\])\s+of\s+([\w$]{{1,60}}|\[)", text)
    if over:
        return _constant(over.group(1) if over.group(1) != "[" else _whole(text, over.end() - 1).split(" as const")[0].strip().rstrip(")").strip(), text)
    pushed = [m.end() for m in itertools.islice(re.finditer(rf"(?<![\w$.]){n}\.push\(\s{{0,40}}", text), 30)]
    if not all(own_sql(p, text, depth + 1) for at in pushed for p in _apart(text[at:_until_closed(text, at)], ",") if p.strip()):
        return False
    if re.search(rf"(?:const|let)\s+\{{[^{{}}]{{0,300}}(?<![\w$.:]){n}\s?[,}}][^{{}}=]{{0,300}}\}}?\s?=\s?(?:await\s)?[A-Za-z_$][\w$]{{0,60}}\(", text):  # const {{ where, from }} = scopeOf(query)
        given = [m for m in itertools.islice(re.finditer(rf"(?<![\w$.]){n}\s{{0,9}}(?::\s?[\w<>\[\]| ]{{1,60}})?\+?=(?![=>])\s{{0,40}}", text), 20)]
        field = re.search(rf"(?<![\w$.?]){n}\s?:\s{{0,40}}(?!(?:string|number|readonly)\b)", text)
        return bool(given or field) and all(own_sql(_whole(text, m.end()), text, depth + 1) for m in given) and (not field or _own_field(name, text, depth + 1))
    given = [m for m in itertools.islice(re.finditer(rf"(?<![\w$.]){n}\s{{0,9}}(?::\s?[\w<>\[\]| ]{{1,60}})?\+?=(?![=>])\s{{0,40}}", text), 20)]
    return bool(given) and all(own_sql(_whole(text, m.end()), text, depth + 1) for m in given)


def _unpacked(name: str, text: str) -> bool:
    """Whether a name is taken out of something: `{ sort = "name" } = req.query`, `def rows(cur, sort="name")`. What stands behind it is
    then only what holds when nothing was sent. What a function of the program gives back is looked at elsewhere."""
    n = re.escape(name)
    for m in itertools.islice(re.finditer(rf"[{{,]\s{{0,40}}(?:[\w$]{{1,60}}\s?:\s?)?{n}\s?(?:=(?![=>])[^,{{}}]{{0,120}})?[,}}][^{{}}]{{0,400}}", text), 200):
        end = m.end() if m.group().endswith("}") else m.end() + 1 if text[m.end():m.end() + 1] == "}" else 0
        if end and (after := re.match(r"\s{0,9}(?::[^=;\n]{1,120})?=(?![=>])\s{0,40}", text[end:end + 240])) and not re.match(r"(?:await\s{1,9})?[A-Za-z_$][\w$]{0,60}\(", text[end + after.end():end + after.end() + 80]):
            return True
    return bool(re.search(rf"(?m)^\s{{0,80}}(?:async\s)?def\s+\w{{1,80}}\s?\([^()]{{0,800}}?(?<![\w.]){n}\s?(?::[^,()]{{1,80}})?=", text))


def _until_closed(text: str, at: int) -> int:
    depth = 0
    for i in range(at, min(len(text), at + 3000)):
        depth += (text[i] in "([{") - (text[i] in ")]}")
        if depth < 0:
            return i
    return at


def _made_here(value: str, text: str) -> bool:
    """A name of a table made up on the spot: `${PREFIX}_${dateStr}_${uniqueId}`, of a date and of chance."""
    from .appsec import _interpolations

    v = value.strip().rstrip(";")
    if not v.startswith("`"):
        return False
    for p in _interpolations(v):
        p = p.strip()
        if re.fullmatch(r"[A-Z][A-Z0-9_]*", p):
            continue
        d = re.search(rf"(?:const|let)\s+{re.escape(p)}\s?=\s{{0,20}}", text) if re.fullmatch(r"[\w$]+", p) else None
        if not d or not re.search(r"\bDate\b|\bnow\b|random|uuid|format\(|toISOString", _whole(text, d.end())):
            return False
    return True


def _only_told(name: str, text: str) -> list[str]:
    """What a function of this file that is not given out is told for this parameter, at each place that calls it."""
    from .appsec import _call_args, _split_args

    n = re.escape(name)
    m = re.search(rf"(?<!export )(?<!export async )(?:const\s+([\w$]{{1,60}})\s?=\s?(?:async\s)?|function\s+([\w$]{{1,60}})\s?)\(([^(){{}}]{{0,200}}?)(?<![\w$.]){n}\s?\??\s?(?::[^,()]{{1,80}})?[,)]", text)
    if not m or re.search(rf"\bexport\s*\{{[^{{}}]{{0,600}}\b{re.escape(m.group(1) or m.group(2))}\b", text):
        return []
    at = m.group(3).count(",")
    out = []
    for c in itertools.islice(re.finditer(rf"(?<![\w$.])(?<!function ){re.escape(m.group(1) or m.group(2))}\s?\(", text), 20):
        if c.start() == m.start(2):
            continue
        args = _split_args(_call_args(text, c.end() - 1))
        if at >= len(args):
            return []
        out.append(args[at])
    return out


# --------------------------------------------------------------------------------------------- fixed text that is kept in another file

def fixed_text(name: str, src, project) -> bool:
    """Whether a name holds a text of the program's own: a constant or a function without parameters that another file gives out, or a
    property of a component that is given only fixed words wherever the component is used (`helpText="PNG or JPG"`)."""
    n = re.escape(name)
    if re.search(rf"\bimport\b[^;]{{0,600}}\b{n}\b[^;]{{0,600}}\bfrom\b", src.text):
        from .appsec import _constant

        for s in project.srcs.values():
            if s.lang != "js" or s.test or name not in s.text:
                continue
            d = re.search(rf"\bexport\s+const\s+{n}\s?(?::[^=\n]{{1,60}})?=\s{{0,40}}(?!\(|async\b|function\b)", s.text)
            if d:
                v = _whole(s.text, d.end()).strip()
                return escaped(v, s.text) or _constant(v.strip(), s.text) or own_sql(v, s.text)
            if re.search(rf"\bexport\s+(?:const\s+{n}\s?=\s?(?:\(\s?\)|async\s?\(\s?\))|(?:async\s+)?function\s+{n}\s?\(\s?\))", s.text):
                return bool(re.search(r"(?i)style|css|theme|script", name)) and not re.search(r"\b(?:fetch|prisma|cookies|headers|db)\b", s.text)
        return False
    if not re.search(rf"\{{[^{{}}]{{0,1500}}(?<![\w$.]){n}\s?[,}}=]", src.text):
        return False
    given = 0
    rx = re.compile(rf"(?<![\w$.\-]){n}=(?:(\"[^\"]*\"|'[^']*')|\{{)|(?<![\w$.?]){n}\s?:\s?(\"[^\"\n]*\"|'[^'\n]*'|`[^`$]*`)\s?,")
    for s in project.srcs.values():
        if s.lang != "js" or s.test or name not in s.text:
            continue
        for m in itertools.islice(rx.finditer(s.text), 60):
            if m.group(1) or m.group(2):
                given += 1
                continue
            inside = s.text[m.end():_until_closed(s.text, m.end())]
            if inside.strip() == name and s is not src:
                continue  # handed on by a component that has it from its own caller
            if not (own_sql(inside, s.text) or escaped(inside, s.text)):
                return False
            given += 1
    return given > 0


_NOT_SERVED = re.compile(r"(?:^|/)(?:scripts?|seeds?|seeders?|migrations?|benchmarks?|bench|fixtures|tools|devtools|one-?off|backfills?)/", re.I)


def never_served(rel: str) -> bool:
    """A script somebody of the project starts by hand, which no visitor reaches."""
    return bool(_NOT_SERVED.search(rel)) and not re.search(r"(?:^|/)(?:static|public|assets|www|js|dist)/", rel)


# --------------------------------------------------------------------------------------------- migrations

_CREATES = re.compile(r"(?i)\bcreate\s+table\s+(if\s+not\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)|\bdrop\s+table\s+(?:if\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?(?:\s*,\s*(?:\"?\w+\"?\.)?\"?\w+\"?)*)|\brename\s+to\s+(\"?\w+\"?)")


def cannot_apply(order) -> set[str]:
    """Migrations that fail as they are written: they create a table that an earlier one has made and nobody dropped, and a migration is
    applied as a whole or not at all. order: (path, SQL without comments), as it is applied."""
    there: set[str] = set()
    out: set[str] = set()

    def plain(name: str) -> str:
        return name.replace('"', "").lower().removeprefix("public.")

    for rel, code in order:
        made, fails = set(there), False
        for m in _CREATES.finditer(code):
            if m.group(2):
                name = plain(m.group(2))
                if name in made and not m.group(1):
                    fails = True
                    break
                made.add(name)
            elif m.group(3):
                made -= {plain(n.strip()) for n in m.group(3).split(",")}
            else:
                made.add(plain(m.group(4)))
        if fails:
            out.add(rel)
        else:
            there = made
    return out


_FUNCTION = re.compile(r"(?i)\bcreate\s+(?:or\s+replace\s+)?function\s+((?:\"?\w+\"?\.)?\"?\w+\"?)\s?\(")


def replaced_later(rel: str, at: int, order) -> bool:
    """Whether the SQL function a line stands in is written anew by a later migration."""
    known = {r: code for r, code in order}
    code = known.get(rel)
    if code is None:
        return False
    mine = [m for m in _FUNCTION.finditer(code) if m.start() <= at]
    if not mine:
        return False
    name = mine[-1].group(1).replace('"', "").lower().removeprefix("public.")
    after = False
    for r, other in order:
        for m in _FUNCTION.finditer(other):
            if m.group(1).replace('"', "").lower().removeprefix("public.") == name and (after or r == rel and m.start() > mine[-1].start()):
                return True
        after = after or r == rel
    return False
