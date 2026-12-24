"""Holes in an app told by what the code does, not by what it calls things.

A race is a number that is read, compared and written back from what was read, be it credits, seats or minutes. A negative amount is a number out
of the request that is taken away from somebody's balance with nothing that keeps it above zero, whatever its name. A payment event nobody signed
is a request that says what happened, on a route no one signs in to, after which something is marked as paid. A login code is a number that a route
compares with one it has kept before it signs somebody in. Nothing is run."""

from __future__ import annotations

import itertools
import re
from functools import lru_cache

from . import elsewhere, whose
from .appsec import (CODE_PATH, PROVIDER_CHECK, R_CODE, R_DB, R_PAYMENT, R_QUANTITY, R_RACE, SQL, Handler, _call_args, _close, _own_words, _says, _split_args, _value_after, assigns, limited)
from .lazyre import lazy

_READS = lazy(r"\b(?:find\w*|select|first\w*|get\w*|query|one\w*|scalar\w*|fetch\w*|load\w*|single|maybeSingle|by_?[iI]d)\s{0,9}\(|\bSELECT\b")
_HELD = lazy(r"(?i)isolationLevel|serializable|for[_ ]update|\.for\(\s{0,9}['\"](?:update|no key update)|(?<![\w-])lock(?:ed|ing|s)?\b|Lock\s?\(|lockMode|pessimistic|mutex|redlock|advisory|semaphore|\brunTransaction\s?\(|\brun_transaction\b|@transactional\b(?=[^\n]{0,60}serial)")
_CHECKED = lazy(r"(?:\bif\b|\?\s|&&|\|\||\bunless\b|\bassert\b)[^\n]{0,160}?(?<![\w$.])([A-Za-z_$][\w$]{0,40})(?:\??!?\.|\[['\"])([A-Za-z_][\w$]{0,40})(?:['\"]\])?")
_ONCE = re.compile(r"(?i)(?:is_?|was_?|has_?been_?)?(?:used|redeemed|claimed|consumed|spent|accepted|taken|sold|activated|paid_?out|withdrawn)(?:_?(?:at|on|by|date))?$")
_KEEPS = lazy(r"\.save\s?\(|\bcommit\s?\(|\.update\s?\(|\.flush\s?\(|\bdb\.(?:add|merge)\s?\(|\.put\s?\(")


# A row that can exist only once, or a lock taken elsewhere in the file. `.returning(` or `updateMany(` of another table is neither.
_ONE_OF_A_KIND = re.compile(r"(?i)isolationLevel|serializable|FOR UPDATE|select_for_update|\block\b|Lock\s?\(|mutex|redlock|advisory|ON CONFLICT|onConflict|@@?unique\b|\bunique\s?[(:=]|UniqueConstraint|IntegrityError|P2002|\b11000\b|\b23505\b")


def _says_again(rest: str, f: str) -> bool:
    """Whether the write that spends it asks once more for one that is not spent: `.where(and(eq(v.id, id), isNull(v.usedAt)))`."""
    for m in itertools.islice(re.finditer(rf"\b{f}\b['\"]?\s?[:=](?!=)", rest), 20):
        start = max(rest.rfind(";", 0, m.start()), rest.rfind("await ", 0, m.start()), rest.rfind("\n\n", 0, m.start()), m.start() - 1500) + 1
        ends = [e for e in (rest.find(";", m.end()), rest.find("\n\n", m.end()), rest.find("await ", m.end())) if e >= 0]
        said = rest[max(0, start):min([*ends, m.end() + 1500])]
        if re.search(rf"\b{f}\b['\"]?\s?(?:[:=,]{{1,2}}|\bis\b|\.is_\(|\))[^\n;]{{0,30}}(?i:\bnull\b|\bnone\b|\bfalse\b)|(?i:is_?null)\([^()\n]{{0,80}}\b{f}\b|\b{f}__isnull\b|\.is_\(\s?None|\bnot_?\([^()\n]{{0,60}}\b{f}\b|~\s?[\w.]{{1,60}}\.{f}\b", said):
            return True
    return False


def race(h: Handler, out) -> None:
    """account.credits is read, compared and written back as account.credits - 2: two requests at once both pass, and one of them is free."""
    body = h.body
    if h.src.client or _HELD.search(body) or not _READS.search(body):
        return
    read = {}
    for name, value in itertools.islice(assigns(body, h.src.lang == "js"), 300):
        if _READS.search(value) or read and (first := re.match(r"\s*([A-Za-z_$][\w$]*)(?:\??\.rows)?(?:\??\.)?\[0\]|\s*([A-Za-z_$][\w$]*)(?:\??\.rows)?\??\.at\(0\)", value)) and (first.group(1) or first.group(2)) in read:
            read.update(dict.fromkeys(re.findall(r"[A-Za-z_$][\w$]*", name.split(":")[0] if name[:1] not in "[{" else name), True))
    if not read:
        return
    for m in itertools.islice(_CHECKED.finditer(body), 200):
        on, field = m.group(1), m.group(2)
        rest = body[m.end():]
        if on not in read:
            continue
        v, f = re.escape(on), re.escape(field)
        it = rf"(?<![\w$.]){v}(?:\??!?\.{f}\b|\[['\"]{f}['\"]\])"
        # What is spent, or a place that is taken while it is held against the most there may be: an attempt that is counted is neither.
        full = re.match(rf"\s?(?:>=?|<|===?)\s?{v}\??!?\.\w", rest) or re.search(rf"(?:{v}\??!?\.\w{{1,40}}\s?(?:<=?|>|===?)\s?)$", body[max(0, m.start(1) - 200):m.start(1)])
        sign = "[-+]" if full else "-"
        less = re.search(rf"\b{f}['\"]?\s?[:=]\s?(?:Number\(|int\(|Decimal\()?\s?{it}\)?\s?{sign}\s?[\w$(]|{it}\s?{sign}=\s?[\w$(]", rest)
        if less and (":" in less.group() or _KEEPS.search(rest, less.end())):
            pass
        elif _ONCE.match(field) and not re.match(r"\s?(?:\(|\.)", rest) and re.search(rf"\b{f}\s?[:=](?!=)\s?(?:new\s+Date|true\b|True\b|Date\.now|now\(|datetime|timezone|func\.now|FieldValue|sql`|user\b|\w{{0,20}}[iI]d\b)|{it}\s?=(?!=)", rest):
            if _ONE_OF_A_KIND.search(body) or _says(_ONE_OF_A_KIND, h.src.text) or _says_again(rest, f):
                continue
        else:
            continue
        if re.search(rf"\b(?:where|filter\w*|and_|and)\b[^\n]{{0,200}}\b{f}\b[^\n]{{0,60}}(?:gte?|>=|null|None|false|False|isNull|is_\()", rest):
            continue  # the write says once more what must hold: that is one step
        out.add(R_RACE, "medium", h.src, h.start + m.start(1), f"{h.where} reads {field[:40]}, checks it and writes it back in separate steps; parallel requests all pass the check")
        return


# --------------------------------------------------------------------------------------------- what a row was made of

_MAKES = re.compile(r"\b(?:create\w{0,20}|insert\w{0,20}|upsert|save|build|add|new\s+[A-Z][\w$]{0,80}|[A-Z]\w{0,80})\s?\(")


def made_by_the_server(body: str, value: str, t, js: bool) -> bool:
    """Whether order.total is a field of a row this function has just made, and what it put there does not come from the request:
    the gift note beside it, which does, makes nobody pay less."""
    m = re.fullmatch(r"\(?\s*([A-Za-z_$][\w$]{0,60})\??\.([A-Za-z_$][\w$]{0,60})\s*\)?[\s,;]*", value)
    if not m or t.source(value):
        return False
    row, key = re.escape(m.group(1)), re.escape(m.group(2))
    made = [said for lhs, said in assigns(body, js) if re.search(rf"(?<![\w$]){row}(?![\w$])", lhs) and _MAKES.search(said)]
    if not made:
        return False
    for said in made:
        if re.search(r"\.\.\.\s?[\w$.]{0,80}(?:body|input|data|payload)\b|\*\*|\b(?:data|values)\s?[:(]\s?(?:req|request)\.body\b", said):
            return False
        for f in itertools.islice(re.finditer(rf"(?<![\w$.]){key}(?:\s?[:=](?![=>])\s?|(?=\s?[,}}\n]))", said), 5):
            given = _value_after(said, f.end(), not js) if f.group().strip()[-1:] in ":=" else m.group(2)
            if t.flows(given):
                return False
    return True


# --------------------------------------------------------------------------------------------- the name an upload is kept under

_A_FILE = re.compile(r"([A-Za-z_$][\w$]{0,60})\??\s?:\s?(?:MultipartFile|SavedMultipartFile|Express\.Multer\.File|Multer\.File|UploadedFile|FileUpload|formidable\.File)\b|(?:const|let|var)\s{1,9}([\w$]{1,60})\s?(?::[^=\n]{1,80})?=\s?(?:await\s)?(?:req|request|c\.req|ctx\.request)\.(?:file\b|files?\s?\()|"
                     r"\bfor\s(?:await\s)?\((?:const|let)\s{1,9}([\w$]{1,60})\s{1,9}of\s(?:await\s)?(?:req|request)\.(?:files|parts)\b")
_ITS_OWN = re.compile(r"randomUUID|\buuid|nanoid|randomBytes|\bulid\b|cuid|createHash")
_CUT = re.compile(r"\b(?:path\.)?basename\s?\(|sanitiz|slugify|filenamify|secure", re.I)


def kept_names(src, project, out) -> None:
    """createWriteStream(join(folder, sheet.filename)): the uploader picks the name, and with it the type a browser takes the file for."""
    from .appsec import _SERVES, FS_WRITE, R_UPLOAD, TYPE_CHECK

    text = src.text
    if src.client or not FS_WRITE.search(text):
        return
    files = {re.escape(next(g for g in m.groups() if g)) for m in itertools.islice(_A_FILE.finditer(text), 50)}
    if not files:
        return
    for w in itertools.islice(FS_WRITE.finditer(text), 50):
        args = _call_args(text, w.end() - 1)
        where = (_split_args(args) or [""])[0]
        if re.fullmatch(r"\s*[\w$]{1,60}\s*", where):
            where = next((v for k, v in assigns(text[max(0, w.start() - 3000):w.start()], True) if k.strip() == where.strip()), where)
        if not re.search(rf"(?<![\w$.])(?:{'|'.join(sorted(files))})\??\.(?:filename|originalname|originalFilename|name)\b", where) or _ITS_OWN.search(where) and "extname" not in where:
            continue
        if not _CUT.search(where) and "extname" not in where:
            out.add(R_UPLOAD, "high", src, w.start(), "the file is stored under the name the uploader sent, which can climb out of the folder")
            return
        looked = any(TYPE_CHECK.search(_IMPORTED_TYPE.sub(" ", s.text)) for s in project.srcs.values() if s.lang == "js" and not s.client and not s.test and (s is src or _A_FILE.search(s.text)))
        if not looked:
            served = any(_SERVES.search(s.text) for s in project.srcs.values() if s.lang == "js" and not s.test)
            out.add(R_UPLOAD, "high" if served else "medium", src, w.start(), "the file keeps the ending the uploader gave it" + (" in an app that serves its files" if served else "") + ": an .html or .svg runs script on this site for whoever opens it")
            return


_IMPORTED_TYPE = re.compile(r"\bimport\s+type\b[^\n]*|\bcontent-?type['\"]?\s?[,:]\s?['\"][^'\"\n]*['\"]", re.I)


# --------------------------------------------------------------------------------------------- amounts below zero

_NUM = r"((?:Number|parseInt|parseFloat|int|float|Decimal|BigInt)\(\s?)?(-?[A-Za-z_$][\w$]{0,40}(?:\??!?\.[\w$]{1,40}|\[['\"]\w{1,40}['\"]\]){0,4})"
_TAKES = (
    lazy(rf"\bdecrement\s?:\s?{_NUM}"),
    lazy(rf"\bdecrement\(\s?['\"]\w{{1,40}}['\"]\s?,\s?(?:\{{\s?by\s?:\s?)?{_NUM}"),
    lazy(rf"(?<![\w$])[\w$]{{1,40}}(?:\.[\w$]{{1,40}}){{1,3}}\s?-=\s?{_NUM}"),
    lazy(rf"\b(\w{{2,40}})\s?[:=]\s?(?:F\(\s?['\"]\1['\"]\s?\)|[\w$]{{1,40}}(?:\.[\w$]{{1,40}}){{0,2}}\.\1)\s?-\s?{_NUM}"),
    lazy(rf"\$inc\s?:\s?\{{[^{{}}\n]{{0,80}}:\s?-\s?{_NUM}"),
    lazy(rf"\bsql`[^`\n]{{0,120}}\s-\s\$\{{\s?{_NUM}"),
)
_SQL_TAKES = lazy(r"(?i)\bset\b[^;]{0,300}?\b(\w{2,40})\s?=\s?(?:\w{1,40}\.)?\1\s?-\s?(\$\d{1,2}|\?|%s|:\w{1,40}|%\(\w{1,40}\)s|@\w{1,40})")
_LOW = re.compile(r"(?i)\bpositive\b|\bpositive\w{0,20}\s?\(|\bnatural\w{0,20}\s?\(|\b(?:from|lowest|lower|low|floor|at_?least)\s?[:=]\s?[1-9]|\.min\(|\bminimum\b|\bexclusiveMinimum\b|\.gte?\(|\bg[te]\s?=|min_value|MinValue|nonnegative|PositiveInt|PositiveDecimal|conint|condecimal|minValue|isInt\(\s?\{\s?min|\bmin\s?:|Math\.(?:abs|max)\(|\babs\(|\bmax\(\s?[01]\b|greater\(|moreThan\(|is_?positive")


@lru_cache(maxsize=512)
def _kept_above_zero(key: str, text: str) -> bool:
    """Whether a file says that this value must not be negative: in a comparison, in a schema, in a decorator."""
    k = re.escape(key)
    if key not in text:
        return False
    if re.search(rf"\b{k}\b['\"\])]{{0,3}}\s?(?:<\s?[01]\b|<=\s?0\b|>\s?0\b|>=\s?[01]\b)|(?<![\w.])[01]\s?(?:<=?|>=?)\s?[\w$.\[\]'\"(]{{0,60}}\b{k}\b", text):
        return True
    for m in itertools.islice(re.finditer(rf"\b{k}\b", text), 200):
        end = text.find("\n", m.end())
        line = text[m.end():min(len(text) if end < 0 else end, m.end() + 300)]
        said = re.match(r"['\"]?\s?\??\s?[:=](?!=)", line)
        if not said:
            continue
        opened = re.search(r"[({\[]\s*$", line)
        if opened:  # points: {\n type: "integer",\n minimum: 1
            at = m.end() + opened.start()
            line += text[at:_close(text, at, limit=1500)]
        more = re.compile(r"(?:[^\S\n]*\n\s*\.[^\n]{1,120}){1,6}").match(text, len(text) if end < 0 else end)
        above = text[max(0, m.start() - 300):m.start()].split("\n")[-5:]
        if _LOW.search(line.split(",")[0] if "{" not in line and "(" not in line else line) or more and _LOW.search(more.group()) or re.search(r"@(?:Min|IsPositive|Positive)\b", "\n".join(a for a in above if a.strip()[:1] in ("@", "") or a is above[-1])):
            return True
    return False


def _read_with(h: Handler, helpers) -> list[str]:
    """The files that take part in a route: its own, those of what hands it on, and the ones they import."""
    from .reach import _imported, _stem

    texts, stems, one = [], set(), h
    while one is not None:
        texts.append(one.src.text)
        stems |= {stem for _, stem in _imported(one.src.text).values()} | set(re.findall(r"(?m)^[ \t]*(?:from|import)\s+[\w.]*?(\w+)(?:\s+import\b|\s*$)", one.src.text))
        one = one.outer
    texts += [s.text for s in helpers.project.srcs.values() if s.lang == h.src.lang and not s.test and _stem(s.rel) in stems][:40] if helpers is not None else []
    return texts


def _bounded_before(h: Handler, value: str, t) -> bool:
    """Whether the route that hands the number over read it with a lower bound: rods = wholeNumber(form, "rods", { from: 1 })."""
    one = h
    while one.outer:
        at, _ = one.called or (0, "")
        one = one.outer
        opened = one.body.find("(", at)
        args = _call_args(one.src.text, one.start + opened, one.src.lang != "js") if opened >= 0 else ""
        given = set(re.findall(r"[A-Za-z_$][\w$]*", args))
        low = {name.strip() for name, said in itertools.islice(assigns(one.body, one.src.lang == "js"), 300) if _LOW.search(said)} & given
        if low and (value in low or value not in given and len(low) == 1):
            return True
    return False


def below_zero(h: Handler, out, helpers=None) -> None:
    """from.balance -= points, with nothing that says points is more than zero: a gift of -500 fetches 500."""
    body, t = h.body, h.taint
    if h.src.client or h.method == "GET":
        return
    found: list[tuple[int, str]] = []
    for rx in _TAKES:
        for m in itertools.islice(rx.finditer(body), 30):
            found.append((m.start(), m.group(m.lastindex or 1)))
    for m in itertools.islice(_SQL_TAKES.finditer(body), 10):
        mark, given = m.group(2), body[m.end():m.end() + 600]
        if mark[0] in ":@" or mark.startswith("%("):
            name = mark.strip(":@%()s") if mark.startswith("%(") else mark[1:]
            hit = re.search(rf"\b{re.escape(name)}['\"]?\s?[:=]\s?([\w$.]{{1,80}})", given)
            found.append((m.start(), hit.group(1) if hit else name))
        else:
            values = re.search(r"['\"`]{1,3}\s?,\s*(?:text\(|)?[\[(]([^\[\]]{1,400})", given)
            n = int(mark[1:]) - 1 if mark[0] == "$" else len(re.findall(r"\?|%s", body[max(0, body.rfind("UPDATE", 0, m.start())):m.end()])) - 1
            parts = _split_args(values.group(1)) if values else []
            if 0 <= n < len(parts):
                found.append((m.start(), parts[n].strip()))
    for at, value in found:
        value = value.lstrip("-").strip()
        if not re.fullmatch(r"[\w$.?!\[\]'\"()]{1,120}", value) or not t.touches(value):
            continue
        if re.match(r"(?:[\w$]{1,40}\.){0,3}(?:[xy]|top|left|right|bottom|width|height|cursor\w{0,10}|offset\w{0,10}|pos(?:X|Y|ition)?)\s?-=", body[at:at + 200]):
            continue  # a place on a page
        keys = {re.sub(r"(?<!['\"\])])['\"\])]+$", "", re.split(r"\.|\[['\"]", value)[-1])}
        for name, said in itertools.islice(assigns(body, h.src.lang == "js"), 300):  # amount = Number(req.body.sum)
            if name.strip() == value and (last := re.search(r"(?<!\w)([A-Za-z_]\w*)['\"\])\s;]*$", said)):
                keys.add(last.group(1))
                if _LOW.search(said):
                    keys = set()
                    break
        if not keys or _bounded_before(h, value, t) or any(_kept_above_zero(k, text) for k in keys for text in _read_with(h, helpers)):
            continue
        out.add(R_QUANTITY, "high", h.src, h.start + at, f"{h.where} takes {value[:40]} away from what somebody has, and nothing says it must be more than zero: a negative one adds to it")
        return


# --------------------------------------------------------------------------------------------- payment events

_WHAT_HAPPENED = lazy(r"(?:\b(?:type|kind|event|status|state|topic|action|result|outcome|\w{0,20}(?:_type|Type|_status|Status|_state|State|_event|Event))\b(?:['\"]\s?(?:\]|\)))?(?:\s?,\s?['\"]['\"]\))?!?\s?(?:===?|==|\bin\b)\s?[(\[]?\s?['\"](?i:[\w.:-]{0,40}(?:paid|succe\w+|settled|complete\w*|captured|renewed|activated|approved|confirmed|received|charged|purchased?|created|updated|credited|ok|done|funded|cleared)[\w.:-]{0,20})['\"])"
                      r"|\bcase\s+['\"](?i:[\w.:-]{0,40}(?:paid|succe\w+|settled|complete\w*|captured|renewed|activated|charged)[\w.:-]{0,20})['\"]")
_GRANTED = lazy(r"\b(?:payment_?[sS]tatus|status|state)\s?[:=](?![=>])\s?(?:\w{1,40}\.)?['\"]?(?i:paid|active|complete[d]?|settled|succeeded|success|fulfilled|confirmed|pro|premium|funded)\b|\b(?:paid|premium|pro|isPaid|is_paid|is_?[pP]ro|is_?[pP]remium|is_?[sS]ubscribed|unlocked|has_?[pP]aid)\s?[:=](?![=>])\s?(?:true|True)\b"
                r"|\b(?:paid_?[aA]t|renews_?[aA]t|current_?period_?end|currentPeriodEnd)\s?[:=](?![=>])|\b(?:plan|tier)\s?[:=](?![=>])\s?['\"](?i:pro|premium|paid|team|business|enterprise|plus|gold|unlimited)|\b(?:credits|balance|coins|points)\s?(?:\+=|:\s?\{\s?increment\b)")
_PROVES = lazy(r"(?i)\bverif|\bsignature\b|\bhmac\b|x-[\w-]{0,40}(?:sign|secret|token)|\bcompare_digest\b|timingSafeEqual|\bsecret\b|\bapi_?key\b|\bauthorization\b|allow_?list|white_?list|\bip_?(?:address|range)")


_MONEY = lazy(r"(?i)pay|order|invoice|subscri|billing|charge|purchase|checkout|wallet|\bplan\b|credit|donation|licen[sc]e|premium|transfer|settle")


def unsigned_payment(h: Handler, out, helpers=None, others=()) -> None:
    """A route nobody signs in to is told that a charge has settled, and marks an order as paid."""
    from .handed import verified

    outermost, said = h, h.body
    while outermost.outer:
        outermost = outermost.outer
        said += "\n" + outermost.body
    if h.src.client or outermost.kind not in ("route", "file") or outermost.method not in ("POST", "ANY", "PUT") or any(f.rule == R_PAYMENT for f in out.findings if f.path == outermost.src.rel):
        return
    if not _WHAT_HAPPENED.search(said) or not (m := _GRANTED.search(h.body)) or not _MONEY.search(f"{outermost.path} {outermost.src.rel} {said}"):
        return
    context = said + "\n" + outermost.guards
    if _PROVES.search(context) or whose.signed_in(context) or PROVIDER_CHECK.search(said) or verified(outermost, helpers, list(others)):
        return
    if not outermost.taint.source(outermost.body) and not outermost.params and outermost.src.lang == "js":
        return
    if outermost.src.lang == "py" and not (outermost.params or outermost.taint.source(outermost.body)):
        return
    happened = _WHAT_HAPPENED.search(outermost.body)
    out.add(R_PAYMENT, "high", outermost.src, outermost.start + (happened.start() if happened else 0), f"{outermost.where} is told by whoever calls it that something was paid for, and marks it so ({m.group().split(':')[0].split('=')[0].strip()}) without checking a signature: anyone can post a fake \"paid\"")


# --------------------------------------------------------------------------------------------- login codes

_SAME = lazy(r"(?<![=!<>])(?:!==?|===?)(?!=)")
_NOT_A_CODE = re.compile(r"(?i)(?:^|[._])(?:state|csrf\w{0,40}|xsrf\w{0,40}|email|id|\w{0,60}_id|\w{0,60}[a-z]Id|type|kind|role|nonce|hash|\w{0,60}(?:session|access|refresh|service|api|csrf)_?token|\w{0,60}captcha\w{0,40}|signature|length|size|status|provider|method|version|origin|host|name|username|phone|password\w{0,40}|action|mode|step|locale|lang|count|key|url|uri|redirect\w{0,40}|grant_type|client\w{0,40}|scope|format)$")
_LETS_IN = lazy(r"(?i)\bsession\b|\btoken\b|\bcookie|\bjwt\b|\blogin\w{0,20}\s?\(|\bsign_?in\w{0,20}\s?\(|\bverified\w{0,3}\s?[:=]|\bpassword\w{0,10}\s?[:=]")


def compared_code(h: Handler, project, out) -> None:
    """entry.digits != digits on /login/finish, as often as somebody likes."""
    if h.src.client or h.method == "GET" or not CODE_PATH.search((h.path or "") + " " + h.src.rel):
        return
    body, t = h.body, h.taint
    for m in itertools.islice(_SAME.finditer(body), 100):
        left = re.search(r"[\w$.?!\[\]\"'()]{1,120}$", body[max(0, m.start() - 122):m.start()].rstrip())
        right = re.match(r"\s*([\w$.?!\[\]\"'()]{1,120})", body[m.end():m.end() + 140])
        if not left or not right:
            continue
        a, b = whose._plain(left.group()), whose._plain(right.group(1))
        for kept, sent in ((a, b), (b, a)):
            name = re.sub(r"(?<!['\"\])])['\"\])]+$", "", re.split(r"\.|\[['\"]", sent)[-1])
            if not re.fullmatch(r"[A-Za-z_$][\w$.]*", kept) or kept in ("null", "None", "undefined", "true", "false", "True", "False") or not re.match(r"[A-Za-z_$]", sent):
                continue
            if re.search(rf"(?:const|let|var)\s+{re.escape(kept)}\s*=\s*(?:await\s+)?[\w$.]*[cC]ookies?\b", body):
                continue  # what the visitor's own browser keeps
            if t.touches(sent) and not t.touches(kept) and not _NOT_A_CODE.search(name) and not _NOT_A_CODE.search(kept) and not kept.startswith(("process.env", "settings.", "config.", "os.environ")) and _LETS_IN.search(body, m.end()):
                if limited(h, project, True):
                    return
                out.add(R_CODE, "high", h.src, h.start + m.start(), f"{h.where} compares {name[:40]} with the one it has kept, with no limit on wrong attempts; a script can try every value")
                return


_DIGITS_JS = lazy(r"Math\.(?:floor|round|trunc)\(\s?(?:10{2,8}\s?\+\s?Math\.random\(\)\s?\*\s?90{2,8}|Math\.random\(\)\s?\*\s?(?:90{2,8}\s?\)?\s?\+\s?10{2,8}|10{3,8}))|Math\.random\(\)\.toString\(\)\.(?:slice|substring|substr)\(\s?-?\d\s?(?:,\s?\d{1,2}\s?)?\)")
_DIGITS_PY = lazy(r"\brandom\.(?:randint|randrange)\(\s?(?:0|10{2,8})\s?,\s?(?:9{3,9}|10{3,9})\s?\)|\brandom\.(?:choices|choice|sample)\(\s?(?:string\.digits|['\"]0123456789['\"])")
_ABOUT_A_CODE = re.compile(r"(?i)(?<![a-z])codes?(?![a-z])|(?<=[a-z])Codes?(?![a-z])|otp|\bpin\b|passcode|log_?in|sign_?in|verif|2fa|mfa|\bsms\b|reset|one_?time")
_OTHER_CODES = re.compile(r"(?i)order|invoice|ticket|track|product|sku|demo|mock|fake|room|game|color|coupon|promo|status|error|http|zip|postal|country|currency|bar_?code|qr")


def weak_digits(src, out) -> None:
    """return f"{random.randint(0, 999999):06d}" in new_code(): six digits that can be worked out from the ones before, whatever holds them."""
    text, py = src.text, src.lang == "py"
    if src.client or src.test or py and re.search(r"SystemRandom|random\s*=\s*secrets", text):
        return
    for m in itertools.islice((_DIGITS_PY if py else _DIGITS_JS).finditer(text), 20):
        begin = text.rfind("\n", 0, m.start()) + 1
        above = re.findall(r"(?:\bdef|\bfunction)\s+(\w+)|(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?\(", text[max(0, begin - 1500):m.start()])
        name = next((a or b for a, b in reversed(above)), "")
        after = text[m.end():m.end() + 600]
        near = f"{src.rel.rsplit('/', 1)[-1]} {name} {text[begin:m.end()]} " + " ".join(re.findall(r"['\"`][^'\"`\n]{0,80}\b(?:code|pin|passcode)\b[^'\"`\n]{0,40}['\"`]", after))
        if _ABOUT_A_CODE.search(near) and not _OTHER_CODES.search(f"{name} {text[begin:m.end()]}"):
            out.add(R_CODE, "high", src, m.start(), f"a code of a few digits is made with {'the random module' if py else 'Math.random()'}, which can be predicted; use {'secrets' if py else 'crypto.randomInt'}")


# --------------------------------------------------------------------------------------------- pieces of SQL

_RAW_JS = lazy(r"\b(?:sql|Prisma|Sequelize|sequelize|knex|db|Kysely|raw)\s?\.\s?(?:raw|literal|unsafe)\s?\(|\.\s?(?:orderBy|addOrderBy|groupBy|addGroupBy|addSelect|having|andHaving)\s?\((?=\s?(?:`|[\w$.]{1,80}\s?[+,)]))")
_RAW_PY = lazy(r"\b(?:RawSQL|literal_column|(?:sa|sqlalchemy|db)\.text)\s?\(|(?<![\w.])text\s?\(|\.extra\s?\(")
_WHERE_JS = lazy(r"\.\s?(?:where|andWhere|orWhere|having|andHaving|leftJoin|innerJoin|leftJoinAndSelect|innerJoinAndSelect|set)\s?\(\s?(?=['\"`])")
_BUILDER = lazy(r"\bcreateQueryBuilder\b|\bQueryBuilder\b|\bgetRepository\b|\btypeorm\b", re.I)


def sql_pieces(h: Handler, out) -> None:
    """orderBy(sql.raw(`${sort} ${dir}`)), RawSQL(f"rank() over (order by {field})"): a piece of a query out of the request."""
    from .appsec import _interpolations

    body, t, py, text = h.body, h.taint, h.src.lang == "py", h.src.text
    if h.src.client:
        return
    for m in itertools.islice((_RAW_PY if py else _RAW_JS).finditer(body), 40):
        if m.group().startswith("text") and "sqlalchemy" not in text:
            continue
        order = not py and re.match(r"\.\s?(?:order|addOrder|group|addGroup|addSelect|having|andHaving)", m.group())
        if order and not _BUILDER.search(text):
            continue  # Knex and Drizzle put a column's name in quotes themselves
        args = _call_args(body, m.end() - 1, py)
        if re.match(r"\s*[rR]?(?:'[^'\\]*'|\"[^\"\\]*\")\s*$", args.split("\n")[0] if "\n" not in args.strip() else ""):
            continue  # text("… WHERE a = :q"), whose values go along on their own
        first = args if m.group().startswith(".extra") else (_split_args(args) or [""])[0]
        parts = _interpolations(first if py else first.lstrip()) if "`" in first or re.search(r"[fF]['\"]", first) else re.split(r"\+", first)
        parts = [p for p in parts if t.touches(p) and not (py and re.search(rf"\b{re.escape(p.strip())}\s?:\s?(?:Optional\[\s?)?(?:int|float|bool|UUID|date|datetime)\b", body)) and not _own_words(p, text) and not (not py and elsewhere.own_sql(p, text)) and not re.search(r"\b(?:Number|parseInt|int|float|escapeId|escape_identifier|quote_ident|quote_name|Identifier)\s?\(", p)]
        if any(t.flows(p) or p.strip() in t.names for p in parts) and not _allowed(parts, body, py):
            out.add(R_DB, "high", h.src, h.start + m.start(), "a piece of an SQL query comes from the request: it can rewrite the query")
            return


def _allowed(parts: list[str], body: str, py: bool) -> bool:
    """if (!COLUMNS.includes(sort)) return …: what is left is a word of the program's own."""
    for p in parts:
        name = re.fullmatch(r"\s*([\w$.]{1,80})\s*", p)
        n = re.escape(name.group(1)) if name else ""
        if not n or not re.search(rf"(?:\.(?:includes|has|hasOwn|indexOf|test)\(\s?(?:\w{{1,40}}\s?,\s?)?{n}\s?\)|(?<![\w$.]){n}\s+(?:not\s+)?in\s|\b(?:hasOwn|match)\([^()\n]{{1,60}},\s?{n}\s?\)|\b{n}\s?(?:!==?|===?|!=|==)\s?['\"])", body):
            return False
    return True


_PIECE = re.compile(r"(?i)\b(?:order\s+by|group\s+by|where|having|limit|offset|union|left\s+join|inner\s+join|join|values|returning|and|or)\b")


def queries_in(literal: str, text: str) -> set[str]:
    """The names in `${LIST} ORDER BY ${sort}` that hold a query written further up."""
    out: set[str] = set()
    if not _PIECE.search(literal):
        return out
    for name in re.findall(r"\{\s?([A-Za-z_$][\w$]{1,60})\s?\}", literal)[:6]:
        m = re.search(rf"(?m)(?:^|[\s;]){re.escape(name)}\s*(?::[^=\n]{{1,60}})?=\s*[rRbB]?(\"\"\"|\'\'\'|['\"`(])", text)
        if not m:
            continue
        end = _close(text, m.end() - 1) if m.group(1) == "(" else text.find(m.group(1), m.end())
        if 0 <= end - m.end() < 20_000 and SQL.search(text[m.end():end]):
            out.add(name)
    return out


def built_conditions(src, own) -> list[int]:
    """.where(`p.name ILIKE '%${term}%'`) of a TypeORM query builder: where a value stands in it."""
    from .appsec import _pasted, _string_at

    out, text = [], src.text
    if src.lang != "js" or not _BUILDER.search(text):
        return out
    for m in itertools.islice(_WHERE_JS.finditer(text), 400):
        lit = _string_at(text, m.end(), False)
        if lit and _pasted(lit[0], text[lit[1]:lit[1] + 200], False, own):
            out.append(m.start())
    return out
