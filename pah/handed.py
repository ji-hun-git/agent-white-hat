"""What a route hands on: the function of another file that does the work, read as if it stood in the route itself, and the schema that
says which fields a visitor may set."""

from __future__ import annotations

import itertools
import re
from functools import lru_cache

from . import whose
from .appsec import _STEPS, _TAIL, ADMIN_CHECK, AUTH, CREATE_JS, JS_WHOLE, PRIV_FIELD, PY_WHOLE, VERIFY, Handler, Out, _as_sent, _call_args, _close, _code_only, _split_args, _top_level, _value_after, assigns
from .lazyre import lazy
from .reach import _CALLS, _entries

_AT_MOST = 40  # functions read for one route


def inner(h: Handler, helpers, deep: int = 3) -> list[Handler]:
    """The functions a route hands request data to, and the ones those hand it to, each as a route of its own that stands behind
    everything the first one has done before."""
    out: list[Handler] = []
    seen = {(h.src.rel, h.start)}
    todo = [(h, 0)]
    while todo and len(out) < _AT_MOST:
        one, depth = todo.pop()
        text, js = one.src.text, one.src.lang == "js"
        for m in itertools.islice(_CALLS.finditer(one.body), 300):
            found = helpers.by_name(m.group(1), text)
            if not found or len(out) >= _AT_MOST:
                continue
            args = _split_args(_call_args(text, one.start + m.end() - 1, not js))
            t = one.taint
            if not any(t.flows(a) for a in args):
                continue
            as_sent = None
            for f in found:
                if (f.src.rel, f.start) in seen or f.keeps:
                    continue
                names, raw, clean, kept, passed = [], [], [], [], []
                for name, at, key in (*f.params, *f.numbers):
                    said = next((a.partition("=")[2] for a in args if re.match(rf"\s*{re.escape(name)}\s*=(?!=)", a)), None) if not js else None
                    said = said if said is not None else args[at] if at < len(args) and (js or not re.match(r"\s*\w+\s*=(?!=)", args[at])) else ""
                    if key and said.lstrip().startswith("{"):
                        said = " , ".join(_entries(said.lstrip(), (key,)))
                    if said and t.flows(said):
                        names.append(name)
                        passed.append((name, said.strip()))
                        clean += [f"{name}.{k}" for k in _filled_in(said.strip(), one)]
                        if said.strip() in t.raw or (JS_WHOLE if js else PY_WHOLE).match(said):
                            raw.append(name)
                        elif js:
                            as_sent = as_sent or _as_sent(one.body, one.raw if one.outer else (), one.as_sent)
                            if said.strip() in as_sent[1] or re.fullmatch(rf"{as_sent[0]}{_STEPS}{_TAIL}", said.strip()):
                                kept.append(name)
                            elif re.fullmatch(rf"{as_sent[0]}{_TAIL}", said.strip()):
                                raw.append(name)
                if not names:
                    continue
                seen.add((f.src.rel, f.start))
                g = Handler(f.src, f.start, f.end, h.method, h.path, one.guards + "\n" + one.body, "route", tuple(names))
                g.raw, g.outer, g.called, g.clean = tuple(raw), one, (m.start(), f.name), tuple(clean)
                g.as_sent, g.passed = tuple(kept), tuple(passed)
                if js:
                    g.who = _told_who(f, args, one)
                out.append(g)
                if depth + 1 < deep:
                    todo.append((g, depth + 1))
    return out


def _told_who(f, args: list[str], h: Handler) -> tuple[str, ...]:
    """The parameters of a function that a route fills with who is signed in: `{ id, userId: ctx.user.id }`."""
    out = []
    for name, at, key in (*f.params, *f.numbers):
        said = args[at].strip() if at < len(args) else ""
        if key and said.startswith("{"):
            said = " , ".join(_entries(said, (key,)))
        if said and whose.names_whose([said], lambda v: _sent(v, h)):
            out.append(name)
    return tuple(out)


def _sent(value: str, h: Handler | None) -> bool:
    while h is not None:
        if h.taint.touches(value):
            return True
        h = h.outer
    return False


def _filled_in(said: str, h: Handler) -> list[str]:
    """The fields of an object that hold nothing out of the request: companyId of { companyId: request.user.companyId, sort }."""
    if said.startswith("{"):
        parts = [p.partition(":") for p in _top_level(said[:_close(said, 0)])]
        return [] if any(k.strip().startswith("...") for k, _, _ in parts) else [k.strip() for k, _, v in parts if re.fullmatch(r"\s*[\w$]+\s*", k) and not h.taint.touches(v or k)]
    return [c[len(said) + 1:] for c in h.clean if c.startswith(said + ".")] if re.fullmatch(r"[\w$]+", said) else []


# --------------------------------------------------------------------------------------------- who may set what

_ROLES = re.compile(r"(?i)admin|owner|staff|superuser|moderator|\broot\b|manager|\bpro\b|premium|paid|enterprise|business|team")
_SHAPED = re.compile(r"\b([A-Z_a-z$][\w$]{0,80})\s*\.\s*(?:parse|safeParse|parseAsync|safeParseAsync|validateSync|validate|validateAsync|cast)\s*\(")
_OWN_ACCOUNT = re.compile(r"(?i)users?\b|account|profile|customer|\bmember\b")


@lru_cache(maxsize=256)
def _shape(name: str, text: str) -> str:
    m = re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]{{1,80}})?=\s*", text)
    if not m:
        return ""
    end = m.end()
    for _ in range(12):  # z.object({…}).strict().omit({ role: true })
        end += len(_value_after(text, end))
        more = re.compile(r"\s*(?=\.\w)").match(text, end)
        if not more or more.end() == end:
            break
        end = more.end()
    return text[m.end():min(end, m.end() + 6000)]


def _guards_with(values: str, helpers) -> bool:
    """Whether the app asks for one of these words before it lets somebody do something: role != "director" is a role whatever it is called."""
    words = [w for w in re.findall(r"['\"]([\w -]{2,40})['\"]", values)][:20]
    if not words or helpers is None:
        return False
    alts = "|".join(map(re.escape, words))
    rx = re.compile(rf"(?i:role|rank|level|position)s?\b['\"\])]{{0,3}}\s?(?:[!=]==?|\bnot\s+in\b|\bin\b)\s?[\[({{]?[^\n]{{0,80}}?['\"](?:{alts})['\"]|\b\w{{0,30}}(?i:role|require|allow|only)\w{{0,20}}\(\s?[\[({{]?[^()\n]{{0,80}}?['\"](?:{alts})['\"]|['\"](?:{alts})['\"]\s?(?:[!=]==?|\bnot\s+in\b|\bin\b)\s?[\w$.?]{{0,60}}(?i:role)")
    return any(rx.search(s.text) for s in helpers.project.srcs.values() if s.lang in ("js", "py") and not s.test and not s.client and "ole" in s.text)


def _granting(shape: str, helpers=None) -> str:
    """The field of a schema with which somebody gives themselves a role or a plan, or ""."""
    for f in PRIV_FIELD.finditer(shape):
        value = _value_after(shape, f.end())
        if not re.match(r"\s*(?:z|v|yup|joi|Joi|s|t|Type)\s*\.", value) or re.search(rf"\.omit\(\s*\{{[^}}]*\b{f.group(1)}\b", shape):
            continue
        if re.search(r"\.never\(|\.literal\(|z\.undefined", value) or re.search(r"\b(?:enum|picklist|oneOf|valid|union)\s*\(", value) and not _ROLES.search(value) and not _guards_with(value, helpers):
            continue
        return f.group(1)
    return ""


def _named_shape(name: str, h: Handler, helpers) -> str:
    here = _shape(name, h.src.text)
    if here or not re.search(rf"\b{re.escape(name)}\b", h.src.text[:h.start] if h.start else h.src.text):
        return here
    return next((s for src in helpers.project.srcs.values() if src.lang == "js" and not src.test and name in src.text and (s := _shape(name, src.text))), "")


def _py_class(name: str, helpers, depth: int = 0) -> str:
    if name not in helpers.classes:
        helpers.classes[name] = ""
        rx = re.compile(rf"(?m)^class[ \t]+{re.escape(name)}[ \t]*(?:\(([^()\n]{{0,200}})\))?[ \t]*:[^\n]*\n((?:[ \t]+[^\n]*\n?|[ \t]*\n){{0,300}})")
        for src in helpers.project.srcs.values():
            if src.lang == "py" and not src.test and "class " + name in src.text and (m := rx.search(src.text)):
                bases = [b.split(".")[-1].strip() for b in (m.group(1) or "").split(",")]
                helpers.classes[name] = "(" + (m.group(1) or "") + ")\n" + m.group(2) + "".join(_py_class(b, helpers, depth + 1) for b in bases if depth < 3 and re.fullmatch(r"[A-Z]\w{0,80}", b) and b not in ("BaseModel", "Enum", "SQLModel", "Base", "Schema"))
                break
    return helpers.classes[name]


def is_choice(kind: str, helpers) -> bool:
    """Whether a parameter's type leaves only the values written in the code: an Enum, a Literal."""
    return kind.startswith("Literal[") or bool(re.fullmatch(r"[A-Z]\w{0,80}", kind)) and bool(re.match(r"\([^)]*Enum\b", _py_class(kind, helpers)))


def _py_granting(kind: str, helpers) -> str:
    for m in re.finditer(r"(?m)^[ \t]+(\w+)[ \t]*:[ \t]*([^\n=#]{1,120})", _py_class(kind, helpers)):
        if not PRIV_FIELD.match(m.group(1) + "= ") or re.search(r"\bexclude\s*=\s*True|\binit\s*=\s*False", m.string[m.end():m.end() + 120].split("\n")[0]):
            continue
        said = m.group(2).strip()
        listed = said if "Literal[" in said else _py_class(said, helpers) if is_choice(said, helpers) else ""
        if listed and not _ROLES.search(listed) and not _guards_with(listed, helpers):
            continue
        return m.group(1)
    return ""


_UNPACKED = lazy(r"\b([A-Z]\w{0,80}|\w{1,80}\.objects\.create_user|\w{1,80}\.objects\.create|create_user|insert|values)\s{0,9}\(\s{0,20}\*\*\s{0,9}(\w{1,80})(?:\.(?:model_dump|dict)\([^()\n]{0,200}\))?")


# for field, value in patch.model_dump().items(): setattr(me, field, value) · me.sqlmodel_update(patch) · update(Singer).values(**patch.model_dump())
_COPIED = (
    lazy(r"\bfor\s{1,9}(\w{1,60})\s{0,9},\s{0,9}\w{1,60}\s{1,9}in\s{1,9}(\w{1,60})((?:\.(?:model_dump|dict)\([^()\n]{0,300}\))?\.items\(\))\s{0,9}:[^\n]{0,200}\n?[^\n]{0,300}?\bsetattr\(\s{0,9}(\w[\w.]{0,60})\s{0,9},\s{0,9}\1\b"),
    lazy(r"(?<![\w.])(\w[\w.]{0,60})\.(?:sqlmodel_update|update|update_from_dict|set)\(\s{0,20}(?:\*\*\s{0,9})?(\w{1,60})((?:\.(?:model_dump|dict)\([^()\n]{0,300}\))?)()\s{0,20},?\s{0,20}\)"),
    lazy(r"\bupdate\(\s{0,9}(\w{1,60})\s{0,9}\)[^\n]{0,300}?\.values\(\s{0,20}(?:\*\*\s{0,9})?(\w{1,60})((?:\.(?:model_dump|dict)\([^()\n]{0,300}\))?)()"),
)
_ONES_OWN = re.compile(r"(?i)(?:^|/)(?:me|self|my\b[\w-]*|profile|account|settings)(?:/|$)")
_MYSELF = re.compile(r"(?i)^(?:me|myself|current_\w+|request\.user|\w*\.current_user)$")


def _copied_over(h: Handler, helpers, head: str) -> tuple[int, str] | None:
    """The same for a record that is there already: whoever is signed in changes their own, and the form has a field for the role."""
    body = h.body
    for rx in _COPIED:
        for m in itertools.islice(rx.finditer(body), 20):
            name, how, on = m.group(2), m.group(3), m.group(4) or m.group(1)
            held = next((v for k, v in assigns(body, False) if k == name), "")
            source = re.match(r"\s*(\w+)\s*\.\s*(?:model_dump|dict)\(", held)
            kind = re.search(rf"\b{re.escape(source.group(1) if source else name)}\s*:\s*(?:Annotated\[\s*)?([A-Z]\w*)", head)
            if not kind or re.search(r"\binclude\s*=", how + held) or not (_ONES_OWN.search(h.path or "") or _MYSELF.match(on) or _OWN_ACCOUNT.search(on)):
                continue
            field = _py_granting(kind.group(1), helpers)
            if field and field not in "".join(re.findall(r"exclude\s*=\s*(\{[^}]*\}|\w+)", how + held)) and not re.search(rf"\b(?:del|pop)\b[^\n]{{0,60}}['\"]{field}['\"]|['\"]{field}['\"]\s?(?:in|not in|==|!=)|(?:==|!=)\s?['\"]{field}['\"]|\bin\s+[A-Z_]{{3,60}}\b", body):
                return h.start + m.start(), field
    return None


def granted_by_schema(h: Handler, helpers) -> tuple[int, str] | None:
    """(place, field) where a sign-up or a profile form is saved with all the fields its schema lets through, a role or a plan among them."""
    body = h.body
    if h.src.lang == "js" and not _SHAPED.search(body):
        return None
    if ADMIN_CHECK.search(body + h.guards) or re.search(r"(?i)superuser|admin|staff|owner_?only|require_?role", h.guards) or helpers.project.role_call(body + "\n" + h.guards) or helpers.project.role_passed(h.guards):
        return None
    if h.src.lang != "js":
        head = body[:body.find(":\n") + 1] or body[:2000]
        for m in itertools.islice(_UNPACKED.finditer(body), 20):
            name = m.group(2)
            held = next((v for k, v in assigns(body, False) if k == name), "")
            source = re.match(r"\s*(\w+)\s*\.\s*(?:model_dump|dict)\(", held)
            kind = re.search(rf"\b{re.escape(source.group(1) if source else name)}\s*:\s*(?:Annotated\[\s*)?([A-Z]\w*)", head)
            if kind and _OWN_ACCOUNT.search(m.group(1)) and (field := _py_granting(kind.group(1), helpers)):
                left_out = re.search(r"exclude\s*=\s*\{([^}]*)\}", m.group() + held)
                if not left_out or field not in left_out.group(1):
                    return h.start + m.start(), field
        return _copied_over(h, helpers, head)
    shaped: dict[str, str] = {}
    for lhs, value in assigns(body, True):
        m = _SHAPED.search(value)
        field = _granting(_named_shape(m.group(1), h, helpers), helpers) if m and m.group(1) not in ("JSON", "Date", "qs", "url", "path", "z") else ""
        if not field:
            continue
        if lhs.startswith("{"):
            parts = _top_level(lhs)
            if any(p.split(":")[0].strip() == field for p in parts):
                continue
            shaped.update({p[3:].strip(): field for p in parts if p.startswith("...")})
            shaped.update({p.partition(":")[2].strip() or "data": field for p in parts if p.partition(":")[0].strip() in ("data", "value")})
        else:
            shaped[lhs.strip()] = field
    if not shaped:
        return None
    for m in itertools.islice(CREATE_JS.finditer(body), 50):
        if not _OWN_ACCOUNT.search(body[max(0, m.start() - 40):m.end()]):
            continue
        args = _code_only(_call_args(body, m.end() - 1))
        for name, field in shaped.items():
            n = re.escape(name) + r"(?:\.data|\.value)?"
            if re.search(rf"\.\.\.\s*{n}\s*[,}}\n]|\b(?:data|set|values)\s*:\s*{n}\s*[,}}\n]|[{{,]\s*{n}\s*[,}}]|^\s*{n}\s*$", args) and not re.search(rf"\b{field}\s*:", args.split("...")[-1].partition(",")[2]):
                return h.start + m.start(), field
    return None


# --------------------------------------------------------------------------------------------- whose event it is

_SHARED = lazy(r"(?:[!=]==?)\s{0,9}(?:[`'\"]?(?:Bearer\s)?\$?\{?)?(?:process\.env|import\.meta\.env|env|os\.environ|os\.getenv|settings|config|c\.env)\b[\w.\[('\"]{0,80}?(?i:secret|token|key|passw|signature)"
               r"|(?:process\.env|env|settings|config)\.\w{0,60}(?i:secret|token|key|passw)\w{0,40}\s{0,9}(?:[!=]==?)")
_CAUGHT = lazy(r"\bcatch\s{0,9}(?:\([^()]{0,60}\)\s{0,9})?(?=\{)|(?m:^)[ \t]*except\b[^\n]{0,200}:[^\n]*\n")
_TAKES_IT = re.compile(r"=\s*(?:await\s+)?(?:JSON\.parse\s*\(|json\.loads\s*\(|(?:req|request)\.(?:body|json|get_json)\b)")


def verified(h: Handler, helpers, others: list[Handler]) -> bool:
    """Whether the sender of a webhook's events is checked: in the route, in what stands before it or in a function it calls."""
    text = h.src.text
    for part in (h.body, h.guards):
        if VERIFY.search(part) or _SHARED.search(part):
            for c in itertools.islice(_CAUGHT.finditer(h.body), 20):  # and what is done with one that fails
                block = h.body[c.end():_close(h.body, c.end())] if h.body.startswith("{", c.end()) else h.body[c.end():c.end() + 400].split("\n\n")[0]
                if _TAKES_IT.search(block) and not re.search(r"\b(?:return|throw|raise)\b", block):
                    return False
            return True
    names = {m.group(1) for part in (h.body, h.guards) for m in itertools.islice(re.finditer(r"(?<![\w$])((?:[\w$]{1,60}\.){0,3}[\w$]{2,80})", part), 400)}
    for name in sorted(names):
        for f in helpers.by_name(name, text):
            inside = f.src.text[f.start:f.end]
            if VERIFY.search(inside) or _SHARED.search(inside):
                return True
    spans = [(o.start, o.end) for o in others if o is not h]
    return any(not any(a <= m.start() < b for a, b in spans) for m in itertools.islice(VERIFY.finditer(text), 200) if text.rfind("import", text.rfind("\n", 0, m.start()) + 1, m.start()) < 0)


# withWorkspace(async ({ workspace }) => …), actionClientUser.action(…), authActionClient, protectedProcedure
_WRAPPED_USER = re.compile(r"\bwith(?:Workspace|Team|Org(?:anization)?|Session|User|Account|Member|Partner|Tenant|Project|Admin|Login)\w{0,30}\b|\b(?:auth(?:enticated)?|protected|private|secure)(?:Action|Procedure|Client)\w{0,20}\b|\bactionClient(?:User|Auth)\w{0,20}\b")


def own_hooks(h: Handler) -> bool:
    """A signed-in user setting up where their own events are sent, which receives none itself."""
    return bool(AUTH.search(h.body + h.guards) or _WRAPPED_USER.search(h.guards) or h.kind == "action" and _WRAPPED_USER.search(h.src.text[max(0, h.start - 600):h.start])) and not re.search(r"\b(?:event|evt|payload)\s*\.\s*(?:type|event|data)\b|['\"](?:type|event)['\"]\s*\]", h.body)


def report_inner(h: Handler, helpers, out: Out, before: int, checks) -> None:
    """The checks of a route on the functions that do its work. A hole seen in the route already is not told twice."""
    told = {f.rule for f in out.findings[before:]}
    for g in inner(h, helpers):
        found = Out(out.only)
        for check in checks:
            check(g, found)
        for f in found.findings:
            key = (f.rule, f.path, f.line)
            if f.rule not in told and key not in out._seen:
                out._seen.add(key)
                out.findings.append(f)
