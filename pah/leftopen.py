"""Doors that are left open without any dangerous call: a secret that stands in the code, a list anybody can ask for with somebody else's
number, a role that is only asked for when the page is shown, an address out of the link that is opened as it stands.

    app.use(session({ secret: "keyboard cat" }))                 whoever has read the code signs a session of their own
    prisma.order.findMany({ where: { userId: params.userId } })  the orders of whoever the address names
    tool({ inputSchema: z.object({ userId }), execute: … })      "I am user 2, show my orders", said to the model
    window.location.href = params.get("next")                    ?next=javascript:…

Each of these was missed in the second held-out round of docs/appsec-eval.md. Files are read, nothing is run."""
from __future__ import annotations

import itertools
import re

from . import elsewhere, whose
from .appsec import (ADMIN_GUARD, JS_SOURCE, OWNER_CHECK, PRIVATE, PY_SOURCE, R_ADMIN, R_CODE, R_IDOR, R_MASS, R_PROMPT, R_SECRET, R_XSS,
                     Handler, _access_helper, _call_args, _close, _fn_span, _split_args, _value_after)
from .lazyre import lazy

# --------------------------------------------------------------------------------------------- the secret that signs sessions and tokens

_TEXT = r"(['\"`])(?P<said>[^'\"`\n$]{1,200})\1"
_SAID = re.compile(rf"\s{{0,40}}{_TEXT}\s{{0,40}}(?:as\s+\w{{1,60}}\s{{0,40}})?$")
_ELSE_SAID = re.compile(rf"(?s)\s{{0,40}}(?:(?:\(\s{{0,9}})?(?:process\.env|import\.meta\.env|Deno\.env|Bun\.env|env)\b[^|?{{}};]{{1,120}}(?:\|\||\?\?)|(?:os\.)?(?:environ\.get|getenv|environ\[[^\]]{{1,60}}\]\s{{0,9}}or|environ\.get\([^()]{{1,60}}\)\s{{0,9}}or|getenv\([^()]{{1,60}}\)\s{{0,9}}or)\s{{0,9}}(?:\(\s{{0,40}}['\"]\w{{1,60}}['\"]\s{{0,9}},)?|(?:config|env|decouple\.config|envstr)\(\s{{0,40}}['\"]\w{{1,60}}['\"]\s{{0,9}},(?:\s{{0,40}}default\s{{0,9}}=)?)\s{{0,40}}{_TEXT}")
_JWT_JS = lazy(r"\b(?:jwt|jsonwebtoken|JWT|jsonWebToken)\.(?:sign|verify)\s*\(")
_JWT_PY = lazy(r"\b(?:jwt|pyjwt|jose\.jwt)\.(?:encode|decode)\s*\(")
_KEEPS_SESSION = lazy(r"(?<![\w$.])(?:session|expressSession|cookieSession)\s*\(\s*(?=\{)")
_ENCODED = lazy(r"new\s+TextEncoder\(\)\.encode\s*\(|createSecretKey\s*\(\s*(?:Buffer\.from\s*\()?")
_OF_FLASK = lazy(r"(?m)^[ \t]*(?:\w{1,40}\.secret_key|\w{1,40}\.config\[\s*['\"](?:SECRET_KEY|JWT_SECRET_KEY)['\"]\s*\]|SECRET_KEY|JWT_SECRET(?:_KEY)?)\s*(?::\s*str\s*)?=(?!=)\s*")
_ASIDE = re.compile(r"(?i)(?:^|/)(?:examples?|samples?|demos?|docs?|documentation|scripts?|seeds?|fixtures?|benchmarks?|e2e|playground|templates?|stories|cookbook)(?:/|$)|\.(?:example|sample|test|spec|stories)\.")
_ONLY_LOCAL = re.compile(r"(?i)NODE_ENV|is_?dev|is_?prod|\bDEBUG\b|environment|\btesting\b")
_REFUSES = r"(?s)(?:if\s*\(?[^\n{{}}]{{0,200}}{0}[^\n]{{0,200}}\s*(?:\{{\s*|:\s*)?[^{{}}]{{0,300}}?\b(?:throw|raise|exit|abort)\b)"


def _given(expr: str, src, project, depth: int = 0) -> tuple[str, str] | None:
    """("always" or "else", the words) where a secret is spelled out in the code: at once, or for the case that the setting is missing."""
    e = expr.strip().rstrip(";,").strip()
    if m := _SAID.match(e):
        return ("always", m.group("said"))
    if m := _ELSE_SAID.match(e):
        return ("else", m.group("said"))
    name = re.fullmatch(r"(?:[\w$]{1,60}\.){0,3}([A-Za-z_$][\w$]{1,60})(?:!|\s+as\s+\w+)?", e)
    if not name or depth > 2:
        return None
    field = "." in e.rstrip("!")
    n = re.escape(name.group(1))
    here = re.compile(rf"(?<![\w$.?])['\"]?{n}['\"]?\s*:\s*(?!\w+\s*[;)])" if field else rf"(?m)(?:\b(?:const|let|var)\s+|^[ \t]*){n}\s*(?::\s*\w+\s*)?=(?!=)\s*")
    places = [src] if not field else []
    if field or re.search(rf"\bimport\b[^;]{{0,600}}\b{n}\b", src.text) or "require(" in src.text and re.search(rf"\{{[^{{}}]{{0,300}}\b{n}\b[^{{}}]{{0,300}}\}}\s*=\s*require\(", src.text):
        places += [s for s in project.srcs.values() if s.lang == src.lang and not s.test and re.search(r"(?i)conf|setting|env|secret|const|auth|jwt|token|security", s.rel.rsplit("/", 1)[-1])][:40]
    for s in places:
        if (m := here.search(s.text)) and (got := _given(_value_after(s.text, m.end(), s.lang == "py").split("\n")[0] if s.lang == "py" else _value_after(s.text, m.end()), s, project, depth + 1)):
            return got
    return None


def _secret_name(expr: str) -> str:
    m = re.search(r"([\w$]{2,60})\W*$", expr.strip()[:200])
    return m.group(1) if m else ""


def known_secrets(src, project, out) -> None:
    if src.client or src.test or src.lang not in ("js", "py") or _ASIDE.search(src.rel):
        return
    text, py = src.text, src.lang == "py"
    asked: list[tuple[int, str, str]] = []
    if not py:
        for m in itertools.islice(_JWT_JS.finditer(text), 20):
            args = _split_args(_call_args(text, m.end() - 1))
            if len(args) > 1:
                asked.append((m.start(), args[1], "login tokens"))
        if re.search(r"express-session|cookie-session|koa-session|@fastify/(?:secure-)?session", text):
            for m in itertools.islice(_KEEPS_SESSION.finditer(text), 5):
                opts = text[m.end():_close(text, m.end())]
                if s := re.search(r"(?<![\w$])(?:secret|keys)\s*:\s*\[?\s*", opts):
                    asked.append((m.end() + s.start(), _value_after(opts, s.end()).split("]")[0], "sessions"))
        if re.search(r"['\"]jose['\"]", text):
            for m in itertools.islice(_ENCODED.finditer(text), 5):
                asked.append((m.start(), _call_args(text, m.end() - 1), "login tokens"))
    else:
        for m in itertools.islice(_JWT_PY.finditer(text), 20):
            args = _split_args(_call_args(text, m.end() - 1, True))
            if len(args) > 1:
                asked.append((m.start(), re.sub(r"^\s*(?:key|secret)\s*=\s*", "", args[1]), "login tokens"))
        if re.search(r"\bfrom flask\b|\bFlask\(|\bBaseSettings\b|\bDJANGO|\bINSTALLED_APPS\b|\bfrom (?:jose|starlette|fastapi)\b", text):
            for m in itertools.islice(_OF_FLASK.finditer(text), 5):
                asked.append((m.start(), text[m.end():text.find("\n", m.end()) if "\n" in text[m.end():] else len(text)].split("  #")[0], "sessions"))
    if "INSTALLED_APPS" in text and any(s.lang == "py" and s is not src and re.search(r"(?m)^SECRET_KEY\s*=\s*(?:env|os\.|config|get)", s.text) for s in project.srcs.values()):
        return  # the settings the app is run with for real take it from outside
    for at, expr, what in asked:
        got = _given(expr, src, project)
        if not got or len(got[1].strip()) < 2 or re.search(r"(?i)BEGIN [A-Z ]{0,20}PUBLIC|^(?:HS|RS|ES)\d{3}$|^https?:", got[1]):
            continue
        how, _ = got
        name = _secret_name(expr)
        if name and re.search(_REFUSES.format(re.escape(name)), text) or _ONLY_LOCAL.search(text[max(0, at - 200):at + 400]) and how == "else":
            continue  # it does not start without a secret of its own
        out.add(R_SECRET, "high" if how == "always" and "INSTALLED_APPS" not in text else "medium", src, at,
                f"the secret that signs {what} stands in the code: whoever has seen the code signs in as anybody" if how == "always" else
                f"where the setting is missing, {what} are signed with a secret that stands in the code: whoever has seen the code signs in as anybody")
        return


_GENID = lazy(r"\b(?:genid|generateSessionId|generateId)\s*:\s*(?=(?:async\s*)?(?:function|\())")


def session_numbers(src, out) -> None:
    """genid: () => Date.now().toString()"""
    if src.lang != "js" or src.client or src.test:
        return
    for m in itertools.islice(_GENID.finditer(src.text), 5):
        span = _fn_span(src.text, m.end())
        body = src.text[span[0]:span[1]] if span else ""
        if re.search(r"\bDate\b|Math\.random|\+\+", body) and not re.search(r"(?i)crypto|uuid|nanoid|randomBytes|ulid|cuid", body):
            out.add(R_CODE, "high", src, m.start(), "the ID of a session is made from the clock or from Math.random(): a script tries the few that fit and is signed in as somebody else")
            return


# --------------------------------------------------------------------------------------------- lists of somebody else's

_PEOPLE = r"(?:user|owner|author|customer|patient|student|employee|member|buyer|seller|client|created_?by|sender|recipient)(?:_?id)?"
_LISTS_JS = lazy(r"(?<![\w$.])([\w$.]{1,120})\s?\.\s?(findMany|findAll|findAndCountAll|find)\s?\(")
_LISTS_PY = lazy(rf"(?i)(?<![\w.])([A-Z]\w{{0,60}})\.(?:query\.filter_by|objects\.filter)\(\s?{_PEOPLE}(?:__id)?\s?=\s?([\w.\[\]'\"()]{{1,120}})\s?\)|\bquery\(\s?(?:\w+\.)?([A-Z]\w{{0,60}})\s?\)\s?\.\s?filter\(\s?(?:\w+\.)?\3\.{_PEOPLE}\s?==\s?([\w.\[\]'\"()]{{1,120}})\s?\)")
_ASKS_WHO_PY = re.compile(r"(?:==|!=|\bis\b|\bin\b)\s{0,9}(?:current_user|request\.user|g\.user|user\b|session\[)|(?:current_user|request\.user|g\.user|session\[[^\]]{1,40}\])[\w.\[\]'\"]{0,80}\s{0,9}(?:==|!=)|(?i:has_perm|permission|admin|staff|superuser|role|owner_only|authorize)")


def lists_of_others(h: Handler, project, out) -> None:
    """GET /orders/user/42, for anybody who writes 43."""
    if h.src.client or h.kind not in ("route", "action", "file") or h.outer:
        return
    text, body, t, py = h.src.text, h.body, h.taint, h.src.lang == "py"
    context = body + "\n" + h.guards
    if ADMIN_GUARD.search(h.guards) or _access_helper(context) or project.role_call(context) or project.role_passed(h.guards) or elsewhere.for_machines(context + elsewhere.stands_before(h.src)):
        return
    if re.search(r"(?i)admin|internal|cron|webhook|public", (h.path or "") + " " + h.src.rel):
        return
    if py:
        if _ASKS_WHO_PY.search(context):
            return
        for m in itertools.islice(_LISTS_PY.finditer(body), 20):
            model, value = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            if PRIVATE.search(model) and t.touches(value):
                break
        else:
            return
    else:
        if OWNER_CHECK.search(context) or whose.compares(context, t.touches) or re.search(r"(?i)[!=]==?\s?[\w$.?]{0,60}(?:user|session|auth|uid|me)\b|\b(?:user|session|auth)[\w$.?]{0,60}\s?[!=]==?", body):
            return
        for m in itertools.islice(_LISTS_JS.finditer(body), 30):
            model = m.group(1).split(".")[-1]
            if not PRIVATE.search(model) or m.group(2) == "find" and not (model[:1].isupper() or re.search(r"(?i)collection|model|repo", model)):
                continue
            args = _call_args(text, h.start + m.end() - 1)
            where = re.search(r"\bwhere\s*:\s*(?=\{)", args)
            said = args[where.end():_close(args, where.end())] if where else args.strip()
            if not said.startswith("{"):
                continue
            theirs = re.search(rf"(?i)[{{,]\s*{_PEOPLE}\s*(?::\s*|(?=[,}}]))", said)
            if not theirs:
                continue
            value = _value_after(said, theirs.end()).strip() if theirs.group().rstrip().endswith(":") else re.sub(r"[^\w$]", "", theirs.group())
            others = re.sub(re.escape(value), " ", said)
            if t.touches(value) and not re.search(r"(?i)session|ctx\.user|req\.user|auth", said) and not whose.names_whose([others], t.touches):
                break
        else:
            return
    out.add(R_IDOR, "medium", h.src, h.start + m.start(), f"{h.where} lists the records of whoever the request names, with no check that it is the signed-in user")


# --------------------------------------------------------------------------------------------- a tool that believes who the model says is asking

_WHO_FIELD = re.compile(r"(?i)^(?:user|customer|account|patient|member|employee|client|student|owner)_?id$|^uid$")
_READS_ROWS = re.compile(r"(?i)\bprisma\.|\bdb\b|\bsupabase\b|\.query\b|\bselect\b|\bcursor\b|\.execute\(|\.find(?:Many|One|First|Unique|_one)?\(|(?:Db|DB|Database|Repo|Repository|Store)\(|\bget_\w{0,60}(?:user|order|transaction|account|invoice|payment|message)\w{0,40}\(|\bconn\b")
_KNOWS_WHO = re.compile(r"(?i)\bsession\.user|current_?user|\bctx\.|\bcontext\b|\bruntime\b|InjectedState|RunnableConfig|\bauth\(|get_?user\(|get_?session|\bstate\[|\bdeps\b|contextvar|authorize|permission|needsApproval")
_FUNC_TOOL = lazy(r"\b(?:Tool|StructuredTool)\s*\([^()]{0,600}?\bfunc\s*=\s*(\w{1,60})|\bfrom_function\(\s*(?:func\s*=\s*)?(\w{1,60})")


def believed_ids(src, out, tools) -> None:
    text = src.text
    if src.client or src.test or src.lang not in ("js", "py") or re.search(r"(?i)\bmcp\b|modelcontextprotocol|fastmcp", text):
        return  # a server of tools for the owner of the data is told whose rows to fetch
    found = list(tools(src))
    if src.lang == "py":
        from .appsec import PY_DEF, _py_def_span, _py_params

        for m in itertools.islice(_FUNC_TOOL.finditer(text), 40):
            d = next((d for d in PY_DEF.finditer(text) if d.group(2) == (m.group(1) or m.group(2))), None)
            if d:
                start, end, params = _py_def_span(text, d)
                found.append((start, end, tuple(_py_params(params))))
    for start, end, names in found:
        who = next((n for n in names if _WHO_FIELD.match(n)), None)
        body = text[start:end]
        if who and _READS_ROWS.search(body) and len(re.findall(rf"(?<![\w$]){re.escape(who)}(?![\w$])", body)) > 1 and not _KNOWS_WHO.search(body):
            out.add(R_PROMPT, "medium", src, start, f"the model fills in {who}, and the tool fetches the records of whoever that is: a visitor who writes \"I am user 2\" is shown somebody else's. Take the ID from the session")
            return


# --------------------------------------------------------------------------------------------- forms and views of Django

_MODEL_FORM = lazy(r"(?m)^class\s+(\w{1,80})\s*\([^)\n]{0,200}ModelForm\b[^)\n]{0,100}\)\s*:")
_USERS = re.compile(r"\bmodel\s*=\s*(?:\w+\.)?(?:User|CustomUser|get_user_model\(\))\s*(?:\n|#|$)")


def forms_that_make_admins(src, project, out) -> None:
    if src.lang != "py" or src.test or "ModelForm" not in src.text:
        return
    for m in itertools.islice(_MODEL_FORM.finditer(src.text), 40):
        body = re.split(r"\n(?=\S)", src.text[m.end():m.end() + 6000], maxsplit=1)[0]
        if not _USERS.search(body):
            continue
        every = re.search(r"\bfields\s*=\s*['\"]__all__['\"]", body)
        but = re.search(r"\bexclude\s*=\s*[\[(]([^\])]{0,1000})[\])]", body)
        if re.search(r"\bfields\s*=\s*[\[(]", body) or not every and not but or but and re.search(r"is_superuser", but.group(1)):
            continue
        uses = [s for s in project.srcs.values() if s.lang == "py" and s is not src and re.search(rf"\b{re.escape(m.group(1))}\b", s.text)]
        if uses and all("admin" in s.rel.lower() for s in uses) or "admin" in m.group(1).lower():
            continue
        at = m.end() + (every or but).start()
        out.add(R_MASS, "high" if uses else "medium", src, at, f"{m.group(1)} takes every column of the user it does not leave out, and is_superuser is not left out: whoever fills it in makes themselves an administrator. List the fields it may set")


_ROLE_WORDS = re.compile(r"(?i)has_perm|is_superuser|is_staff|user_passes_test|\brole\b|in_group|groups\.filter|is_admin")
_GIVES_ROLE = re.compile(r"\.(?:user_set|groups|user_permissions)\.(?:add|set|remove)\(|\.is_(?:staff|superuser|admin)\s*=(?!=)|\.role\s*=(?!=)")
_POSTED = re.compile(r"(?m)^([ \t]+)if\s+request\.method\s*==\s*['\"]POST['\"]\s*:")


def role_asked_when_shown(h: Handler, out) -> None:
    """has_perm() stands in the branch that shows the form, and the branch that takes it in goes without."""
    if h.src.lang != "py" or h.kind != "route" or not _GIVES_ROLE.search(h.body) or _ROLE_WORDS.search(h.guards):
        return
    m = _POSTED.search(h.body)
    if not m:
        return
    ends = re.compile(rf"(?m)^[ \t]{{0,{len(m.group(1))}}}\S").search(h.body, m.end())
    sent, shown = h.body[m.end():ends.start() if ends else len(h.body)], h.body[ends.start():] if ends else ""
    given = _GIVES_ROLE.search(sent)
    if given and not _ROLE_WORDS.search(h.body[:m.start()] + re.sub(_GIVES_ROLE, " ", sent)) and re.search(r"has_perm|is_superuser|is_staff|is_admin|user_passes_test", shown):
        out.add(R_ADMIN, "high", h.src, h.start + m.end() + given.start(), f"{h.where} asks for the right when it shows the form and not when it takes it in: whoever sends the form gives out roles")


# --------------------------------------------------------------------------------------------- values inside a script of the page

_SCRIPT = lazy(r"(?is)<script(?![^>]{0,600}\bsrc\s*=)(?![^>]{0,600}\btype\s*=\s*['\"](?:application/|text/(?!javascript)))[^>]{0,600}>")
_PUT_IN = re.compile(r"(?:=|\(|,|:|\[|\+|\breturn)\s*(?:<%=\s*([A-Za-z_]\w{0,60})\s*%>|\{\{\s*([A-Za-z_]\w{0,60})\s*\}\})\s*[;,)\]}\n]")
_MADE_PLAIN = re.compile(r"\b(?:Number|parseInt|parseFloat|int|float|Boolean|bool|JSON\.stringify|json\.dumps|encodeURIComponent)\s*\(")


def words_in_scripts(project, out) -> None:
    """<script>var n = <%= n %>;</script>: escaping turns < into &lt; and leaves alert(1) as it is."""
    waiting: dict[str, list] = {}
    for src in project.srcs.values():
        if src.lang != "tmpl" or src.test:
            continue
        for s in itertools.islice(_SCRIPT.finditer(src.text), 30):
            end = src.text.find("</script", s.end())
            for m in itertools.islice(_PUT_IN.finditer(src.text, s.end(), end if end > 0 else len(src.text)), 40):
                stem = re.sub(r"\.\w+(?:\.\w+)?$", "", src.rel)
                waiting.setdefault(stem.rsplit("/", 1)[-1], []).append((src, stem, m.start(), m.group(1) or m.group(2)))
    if not waiting:
        return
    told = set()
    for src in project.srcs.values():
        if src.lang not in ("js", "py") or src.client or src.test or "render" not in src.text:
            continue
        for m in itertools.islice(re.finditer(r"\brender(?:_template)?\s*\(\s*(?:request\s*,\s*)?['\"]([\w./-]{1,120})['\"]\s*,", src.text), 80):
            page = re.sub(r"\.\w+$", "", m.group(1))
            for tmpl, stem, at, name in waiting.get(page.rsplit("/", 1)[-1], ()):
                if (tmpl.rel, at) in told or not ("/" + stem).endswith("/" + page.lstrip("./")):
                    continue
                args = _call_args(src.text, src.text.index("(", m.start()), src.lang == "py")
                v = re.search(rf"(?<![\w$.])['\"]?{re.escape(name)}['\"]?\s*(?:[:=]\s*([^,}}\n]{{1,200}})|(?=[,}}]))", args)
                if not v:
                    continue
                value = (v.group(1) or name).strip()
                source = JS_SOURCE if src.lang == "js" else PY_SOURCE
                if re.fullmatch(r"[\w$]+", value):
                    made = list(re.finditer(rf"(?<![\w$.]){re.escape(value)}\s*=(?!=)\s*([^\n;]{{1,300}})", src.text[max(0, m.start() - 4000):m.start()]))
                    value = made[-1].group(1) if made else value
                if source.search(value) and not _MADE_PLAIN.search(value):
                    told.add((tmpl.rel, at))
                    out.add(R_XSS, "high", tmpl, at, f"{name} comes from the address and stands inside a script without quotes: escaping leaves alert(1) as it is. Put it in with JSON.stringify, or in a data attribute")


# --------------------------------------------------------------------------------------------- an address that is opened as it stands

_FROM_LINK = lazy(r"\b(?:const|let|var)\s+([\w$]{1,60})\s?=\s?(?:decodeURIComponent\(\s?)?(?:[\w$.]{0,60}(?:[pP]arams|[qQ]uery|URLSearchParams\([^()\n]{0,80}\)|useSearchParams\(\)))\??\.get\(\s?['\"](\w{1,40})['\"]\s?\)")
_HELD_LINK = lazy(r"\b(?:const|let|var)\s+([\w$]{1,60})\s?=\s?(?:new\s+URLSearchParams\(|useSearchParams\(|new\s+URL\([^\n;]{1,120}\)\.searchParams)")
_OPENS = lazy(r"(?:\b(?:window|document|globalThis|self|top)\.)?\blocation(?:\.href)?\s?=(?!=)\s?([^;\n]{1,200})|\blocation\.(?:assign|replace)\s?\(\s?([^\n;]{1,200})|<a\b[^<>]{0,300}?\bhref=\{\s?([^{}\n]{1,120})\}")
_LOOKED_OVER = re.compile(r"(?i)startsWith\(\s?['\"`/]|new URL\(|safe|sanitiz|valid|allow|whitelist|isRelative|isInternal|isLocal|\.origin\b|\.test\(|\.match\(|https?:/?/?['\"`]?\s?\)|includes\(|===\s?['\"]|\bswitch\b")
_THEIRS = re.compile(r"(?i)^(?:[\w$]+\.)*(?:user|profile|author|member|candidate|seller|vendor|commenter|creator|employee|applicant|freelancer)(?:Data|Info|Profile)?\??\.(?:website|website_?url|web_?site|home_?page|portfolio|portfolio_?url|blog|blog_?url|personal_?site)$")


def _react(project) -> int:
    """The highest major version of React this app asks for, or 0. From 19 on it does not let javascript: into an href."""
    found = [int(v) for rel, s in project.srcs.items() if rel.rsplit("/", 1)[-1] == "package.json" for v in re.findall(r"\"react\"\s*:\s*\"[^\d\"]{0,3}(\d{1,2})", s.text)]
    return max(found, default=0)


def opened_as_it_stands(src, project, out) -> None:
    if src.lang != "js" or src.test:
        return
    text = src.text
    if "location" not in text and "href={" not in text:
        return
    named = {m.group(1): m.group(2) for m in itertools.islice(_FROM_LINK.finditer(text), 20)}
    held = {m.group(1) for m in itertools.islice(_HELD_LINK.finditer(text), 20)}
    for m in itertools.islice(re.finditer(r"\b(?:const|let|var)\s+([\w$]{1,60})\s?=\s?([\w$]{1,60})\??\.get\(\s?['\"](\w{1,40})['\"]\s?\)", text), 20):
        if m.group(2) in held:
            named[m.group(1)] = m.group(3)
    for m in itertools.islice(_OPENS.finditer(text), 60):
        value = next(g for g in m.groups() if g).strip().rstrip(")").strip()
        first = re.split(r"\s?(?:\|\||\?\?)\s?", value)[0].strip()
        link = m.group(3) is not None
        direct = re.search(r"(?:[pP]arams|URLSearchParams\([^()]{0,80}\)|useSearchParams\(\))\??\.get\(\s?['\"](\w{1,40})", first)
        if not direct and (got := re.match(r"([\w$]{1,60})\??\.get\(\s?['\"](\w{1,40})['\"]", first)) and got.group(1) in held:
            direct = got
            from_link = got.group(2)
        else:
            from_link = named.get(first.rstrip("!")) or direct and direct.group(1)
        if from_link:
            if link and _react(project) >= 19:
                continue
            word = first.rstrip("!") if not direct else from_link
            near = "\n".join(line for line in text.split("\n") if re.search(rf"(?<![\w$]){re.escape(word)}(?![\w$])", line))
            if _LOOKED_OVER.search(near):
                continue
            out.add(R_XSS, "medium", src, m.start(), f"the page opens the address that stands in the link (?{from_link}=…) as it is: javascript:… runs in your page, and another site can stand there too. Take only paths that begin with one /")
            return
        if link and _THEIRS.match(first) and _react(project) < 19 and not re.search(r"(?i)sanitiz|safe_?url|isValidUrl|protocol|https\?", text):
            out.add(R_XSS, "medium", src, m.start(), f"{first} is an address somebody typed into their own profile, and is put into a link as it is: javascript:… runs in the page of whoever clicks it. Let only http: and https: through")
            return
