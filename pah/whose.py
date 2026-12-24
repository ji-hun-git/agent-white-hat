"""Whose record it is: what an app's tables say about who their rows belong to, and whether a piece of code compares that with who is asking.

A list of nouns that sound private (invoice, order, message) misses the contract, the payslip and the lab result, and a list of owner columns
(user_id, owner_id) misses the patient, the driver and the guest. So a record counts as somebody's own when its table has a column that names a
person, or when it takes a sign-in to read it and it is not a thing everybody reads; and it counts as checked when an ID that did not come out
of the request is compared with one of its columns. Nothing is run."""

from __future__ import annotations

import itertools
import re
from functools import lru_cache

from .lazyre import lazy

# Things everybody may read, signed in or not.
_PUBLIC = frozenset(
    "post article product category tag page country city language plan session migration setting course event recipe movie book show episode film series season track song album artist podcast playlist station author "
    "venue restaurant store shop place location region area map question answer topic thread forum channel community board video photo image picture gallery artwork job vacancy opening position company brand property "
    "listing game level item menu dish ingredient faq news announcement banner feature template theme icon badge achievement leaderboard team player match tournament currency rate module lesson chapter unit skill "
    "package release version doc tutorial quiz exercise config configuration option role permission policy sku variant collection review comment rating reaction poll survey emoji sticker genre keyword label status type "
    "kind model provider integration plugin extension app tool prompt agent bot category catalog offer deal promotion coupon discount voucher service slot timetable route stop line train flight airport hotel room "
    "museum park trail species plant animal pokemon character quote word definition translation color font asset media slide section block widget component entry blog feed source link url redirect sitemap robot "
    "guide sector industry department school university faculty subject cause charity campaign project_template public".split())
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
# A column that names a person, or a reference to the table they are kept in.
_PERSON = r"(?:user|owner|author|creator|created_?by|customer|patient|tenant|org|organi[sz]ation|account|member|student|guest|driver|seller|vendor|merchant|applicant|employee|client|subscriber|holder|sender|uploader|uploaded_?by|buyer|tutor|teacher|parent|resident|borrower|donor|team|workspace|household|clinic|landlord|courier|rider|host|person|people|profile)"
_OWNED = lazy(rf"(?i:(?<![A-Za-z]){_PERSON}_?id\b)|(?i:\breferences\s{{1,9}}[\"`]?(?:\w{{1,40}}[\"`]?\.[\"`]?)?(?:users?|accounts?|profiles?|people|persons?|customers?|members?)\b)|\breferences\(\s{{0,9}}(?:\(\)|\([^()\n]{{0,60}}\))\s{{0,9}}(?::\s{{0,9}}\w{{1,40}}\s{{0,9}})?=>\s{{0,9}}(?:users?|accounts?|profiles?|people|persons?|customers?|members?)\."
              r"|\b(?:ForeignKey|OneToOneField)\(\s{0,40}(?:settings\.AUTH_USER_MODEL|get_user_model\(\)|User\b|[\"'](?:\w{1,40}\.)?(?:User|users?|accounts?|profiles?|customers?|members?|patients?)\b)|@(?:ManyToOne|OneToOne|BelongsTo)\([^\n]{0,60}\b(?:User|Account|Customer|Member|Patient|Profile)\b"
              r"|\bref\s?:\s?[\"'](?:User|Account|Customer|Member|Patient|Profile)[\"']|\b(?:User|Account|Customer|Member|Patient|Profile)\??\s{1,20}@relation\b")
_TABLES = (
    lazy(r"(?m)^model\s{1,9}(\w{1,80})\s{0,9}\{"),  # Prisma
    lazy(r"(?i)\bcreate\s{1,9}table\s{1,9}(?:if\s{1,9}not\s{1,9}exists\s{1,9})?(?:[\"`]?\w{1,60}[\"`]?\.)?[\"`]?(\w{1,80})[\"`]?\s{0,9}\("),
    lazy(r"\b(?:pgTable|mysqlTable|sqliteTable|sequelize\.define)\s?\(\s?[\"'`](\w{1,80})[\"'`]\s?,"),
    lazy(r"(?<![\w$.])([\w$]{1,80})(?:Schema)?\s{0,9}(?::[^=\n]{1,80})?=\s{0,9}new\s{1,9}(?:mongoose\.)?Schema\s{0,9}(?:<[^>\n]{1,80}>)?\s{0,9}\("),
    lazy(r"(?<![\w$.])([A-Z][\w$]{0,80})\.init\s?\("),
    lazy(r"@Entity\([^)\n]{0,80}\)\s{0,40}(?:@\w{1,40}\([^)\n]{0,80}\)\s{0,40}){0,4}(?:export\s{1,9})?(?:default\s{1,9})?class\s{1,9}(\w{1,80})[^{\n]{0,120}\{"),
)
_PY_MODEL = lazy(r"(?m)^class[ \t]{1,9}(\w{1,80})[ \t]{0,9}\([^()\n]{0,200}\)[ \t]{0,9}:[^\n]*\n")


def words(name: str) -> list[str]:
    """labResults, lab_results, LabResult: lab, result."""
    out = [w.lower() for w in _WORDS.findall(name)]
    if out:
        out[-1] = _one(out[-1])
    return out


def _one(word: str) -> str:
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 4 and word.endswith(("ches", "shes", "sses", "xes")):
        return word[:-2]
    return word[:-1] if len(word) > 3 and word.endswith("s") and not word.endswith(("ss", "us", "is")) else word


def key(name: str) -> str:
    return "".join(words(name))


def everybodys(name: str) -> bool:
    """A thing that is there for all to read, by its name: posts, blogPosts, product_categories."""
    said = words(name)
    return bool(said) and (said[-1] in _PUBLIC or said[0] == "public")


def owned_tables(project) -> frozenset[str]:
    """The tables and models of an app that have a column which says whose a row is."""
    out: set[str] = set()
    for s in project.srcs.values():
        if s.test or s.client or s.rel.lower().endswith((".json", ".yaml", ".yml", ".lock", ".md", ".txt", ".toml")):
            continue  # data: a tool that writes migrations keeps a copy of the whole database beside each
        text = s.text
        for rx in _TABLES if s.lang != "py" else ():
            for m in itertools.islice(rx.finditer(text), 400):
                opened = m.end() - 1 if text[m.end() - 1] in "({" else text.find("{", m.end(), m.end() + 200)
                if opened >= 0 and _OWNED.search(text[opened:_until(text, opened)]):
                    out.add(key(re.sub(r"Schema$", "", m.group(1))))
        for m in itertools.islice(_PY_MODEL.finditer(text), 400) if s.lang == "py" else ():
            end = re.compile(r"(?m)^(?=[^\s#)])").search(text, m.end())
            if _OWNED.search(text[m.end():end.start() if end else len(text)][:8000]):
                out.add(key(m.group(1)))
    return frozenset(out)


def _until(text: str, opened: int, limit: int = 8000) -> int:
    depth, end = 0, min(len(text), opened + limit)
    for m in _BRACKET.finditer(text, opened, end):
        depth += 1 if m.group() in "({" else -1
        if depth <= 0:
            return m.end()
    return end


_BRACKET = re.compile(r"[(){}]")

# --------------------------------------------------------------------------------------------- who is asking

_OF_THE_DATABASE = re.compile(r"\bget_(?:db_?|async_?|sync_?)?session\b|\bSession\b|\bsession(?:maker)?\s?[:.=]\s?(?:\w{0,20}Session|execute|query|get|exec|scalars?|add|commit)\b")
_SIGNED_IN = lazy(r"(?i)(?<![a-z])(?:require|ensure|need|must|check|with|only|is|get|load|verify|validate|assert|protect|current|auth|authenticated?|authorized?|protected|logged|signed)_?(?:signed_?|logged_?)?(?:in_?)?(?:session|user|login|auth|authenticated|sign_?in|member|customer|patient|guest|driver|student|seller|token|jwt|account|person|viewer|principal|identity|procedure|in)\b"
                  r"|\brequire[A-Z]\w{2,30}|\brequire_\w{3,30}|\bUseGuards\(|\bLoginRequiredMixin\b|\bIsAuthenticated\b|\blogin_required\b|\b(?:req|request|ctx|c|context|self\.request|locals|state)\.(?:user|session|auth|userId|user_id)\b|\blocals\.\w{0,20}(?:user|session|[a-z]Id)\b|\bauth\(\)|\bgetServerSession\b|\bcurrent_?user\b")


_WHO_ASKS = re.compile(r"\b(?:Depends|Security)\(\s{0,9}(?:\w{1,60}\.)?(?:get_|the_|require_)?(?:current|signed_in|logged_in|authenticated)_\w{1,60}|!\s?(?:event\.|res\.)?locals\.\w{2,40}\s?[)|&]")


def signed_in(code: str) -> bool:
    """Whether it takes a sign-in to get here."""
    return bool(_SIGNED_IN.search(_OF_THE_DATABASE.sub(" ", code)) or _WHO_ASKS.search(code))


# --------------------------------------------------------------------------------------------- compared with the owner

# An ID, by the name it goes by: req.guestId, res.locals.patientId, student.id, claims.sub, c.get("hostId"), request.session["driver_id"]
_IDENTITY = re.compile(r"(?:(?<![A-Za-z])(?:sub|uid|email|username|handle|me)|[a-z](?:Id|ID)|_id|\.(?:id|pk|_id|uuid))(?:\(\))?!?[\"'\])]{0,4}$|(?:^|[\s.(])(?:request\.user|req\.user|current_?user|user|viewer|member|owner|me)$", re.I)
_CASTS = re.compile(r"^(?:await\s+)?(?:(?:String|Number|str|int|UUID|uuid\.UUID|ObjectId|PydanticObjectId|new\s+(?:mongoose\.)?(?:Types\.)?ObjectId|new\s+Types\.ObjectId)\(\s*)+|(?<![)!\s])(?:\s{0,9}\)|\.toString\(\)|\.toHexString\(\)|!|\s{1,9}as\s{1,9}\w{1,60}){1,9}$")


def an_identity(value: str, touches) -> bool:
    """An ID that somebody else than the visitor has put there."""
    value = _CASTS.sub("", value.strip().rstrip(";,").strip())
    return 1 < len(value) < 160 and value[:1] not in "\"'`0123456789{[" and value not in ("undefined", "null", "None") and bool(_IDENTITY.search(value)) and not touches(value)


_ENTRY = re.compile(r"(?<![\w$.\"'])[\"']?([A-Za-z_$][\w$]{0,60})[\"']?\s?(?::(?!:)|==?(?!=))\s?([^,{}\[\]\n;]{1,160})")


_PAIR = re.compile(r"(?:\beq\s?\(\s?[\w$.]{1,80}\s?,|\.\s?(?:where|andWhere|filter|eq)\s?\(\s?[\"'`][\w.]{1,80}[\"'`]\s?,(?:\s?[\"']=[\"']\s?,)?)\s?([^,()\n]{1,120}(?:\([^()\n]{0,60}\))?)")
_IS_PERSON = re.compile(rf"(?i){_PERSON}(?:_?id)?")


_RELATED = re.compile(r"\.\s?(?:\$?related(?:Query)?|\$query|through|belongingTo|ownedBy|heldBy|forUser|forOwner|for_user|for_owner|owned_by|of_user|visibleTo|visible_to|accessibleBy|accessible_by|mine)\s?\(")
_ARG = re.compile(r"[\w$.?!]{3,120}")


def _chain(text: str, dot: int) -> str:
    """What a method is called on, back to its first name: `Mooring.scope({ … })` before `.findByPk(`."""
    i, low = dot, max(0, dot - 1500)
    while i > low:
        c = text[i - 1]
        if c in ")]}":
            depth, j = 0, i - 1
            while j >= low:
                depth += (text[j] in ")]}") - (text[j] in "([{")
                if not depth:
                    break
                j -= 1
            if c == "}" or j < low:
                break
            i = j
        elif c.isalnum() or c in "_$.?!":
            i -= 1
        elif c.isspace() and re.match(r"\s*\??\.", text[i:i + 80]):
            i -= 1
        else:
            break
    return text[i:dot].strip()


def among_ones_own(text: str, dot: int, touches, depth: int = 0) -> bool:
    """Whether a record is looked for only among those of whoever is signed in: `Mooring.scope({ method: ["heldBy", req.session.skipperId] })`,
    `req.skipper.$relatedQuery("moorings")`, or a name such a thing was kept under before (`req.berths = …`)."""
    chain = _chain(text, dot)
    called = chain.find("(")
    if called >= 0 and (any(an_identity(a.rstrip(".?!"), touches) for a in _ARG.findall(chain[called:])) or _RELATED.search(chain) and not touches(chain.split("(")[0])):
        return True
    if called >= 0 or depth > 1 or not re.fullmatch(r"[\w$]{1,60}(?:\.[\w$]{1,60}){0,3}", chain) or chain.split(".")[-1][:1].isupper():
        return False
    kept = [m.end() for m in re.finditer(rf"(?<![\w$.]){re.escape(chain)}\s{{0,9}}=(?![=>])\s{{0,20}}(?:await\s{{1,9}})?", text)][:4]
    ends = [_ends(text, at) for at in kept]
    return bool(ends) and all(text[at:e].strip() and among_ones_own(text, e, touches, depth + 1) for at, e in zip(kept, ends, strict=True))


def _ends(text: str, at: int) -> int:
    depth = 0
    for i in range(at, min(len(text), at + 1500)):
        c = text[i]
        depth += (c in "([{") - (c in ")]}")
        if depth < 0 or not depth and c in ";,":
            return i
        if not depth and c == "\n" and not re.match(r"\s*\??\.", text[i:i + 80]):
            return i
    return min(len(text), at + 1500)


def names_whose(args: list[str], touches) -> bool:
    """find(req.guestId, req.params.id), { id: params.id, guestId: guest.id }: an ID that is not the visitor's to choose goes along."""
    for a in args:
        if an_identity(a, touches):
            return True
        for m in itertools.islice(_ENTRY.finditer(a), 40):
            value = m.group(2).strip()
            if value.count("(") > value.count(")"):  # where: eq(orders.id, …)
                continue
            if m.group(1) not in ("id", "_id", "pk", "uuid") and (an_identity(value, touches) or _IS_PERSON.fullmatch(m.group(1)) and re.match(r"[A-Za-z_$][\w$.]*(?:\(|$)", value) and value not in ("undefined", "null", "None", "true", "false", "True", "False") and not touches(value)):
                return True
        if any(an_identity(m.group(1), touches) for m in itertools.islice(_PAIR.finditer(a), 40)):  # eq(episodes.hostId, c.get("hostId"))
            return True
        for short in re.findall(r"(?<=[{,])\s{0,60}([A-Za-z_$][\w$]{0,60})\s{0,60}(?=[,}])", a)[:40]:  # { id, guestId }
            if short not in ("id", "_id", "pk", "uuid") and an_identity(short, touches):
                return True
    return False


_COMPARES = re.compile(r"(?<![=!<>])(?:!==?|===?)(?!=)")


def compares(code: str, touches) -> bool:
    """visit.patientId !== res.locals.patientId, trip.driver_id != request.state.driver_id: a column of the record against who is asking."""
    for m in itertools.islice(_COMPARES.finditer(code), 200):
        left = re.search(r"[\w$.?!\[\]\"'()]{1,120}$", code[max(0, m.start() - 122):m.start()].rstrip())
        right = re.match(r"\s*(?:await\s+)?([\w$.?!\[\]\"'()]{1,120})", code[m.end():m.end() + 140])
        if not left or not right:
            continue
        a, b = _plain(left.group()), _plain(right.group(1))
        for own, who in ((a, b), (b, a)):
            if re.search(r"[\w$\])]\??\.\w{0,60}(?:Id|ID|_id|By|_by|\.(?:user|owner|author|customer|patient|member))$", own) and not touches(own) and an_identity(who, touches) and own != who:
                return True
    return False


def _plain(expr: str) -> str:
    """`(String(visit.patientId)` is visit.patientId"""
    expr = re.sub(r"(?:\.toString\(\)|\.toHexString\(\))$", "", expr)
    while expr.count("(") > expr.count(")") and "(" in expr:
        expr = expr[expr.index("(") + 1:]
    while expr.count(")") > expr.count("("):
        expr = expr[:expr.rindex(")")]
    return _CASTS.sub("", expr).replace("?.", ".").strip("!")


@lru_cache(maxsize=256)
def kept_in(receiver: str, text: str) -> str:
    """this.repo is a Repository<Invoice>: what it holds are invoices."""
    name = receiver.split(".")[-1]
    m = re.search(rf"\b{re.escape(name)}\s?\??:\s?(?:Repository|MongoRepository|EntityRepository|Model|ReturnModelType|Collection|ModelStatic|DocumentModel|TreeRepository)<\s?(?:typeof\s)?(\w{{1,80}})", text)
    if not m:
        m = re.search(rf"(?<![\w$.]){re.escape(name)}\s?(?::[^=\n]{{1,80}})?=\s?(?:[\w$]{{1,60}}\.){{0,3}}(?:getRepository|collection|model)\s?(?:<[^>\n]{{1,60}}>)?\(\s?[\"'`]?(\w{{1,80}})", text)
    return m.group(1) if m else name


# --------------------------------------------------------------------------------------------- an ID that was looked up together with who is asking

_LOOKED_UP = re.compile(r"(?<![\w$])((?:[\w$]{1,60}\??\.\s{0,40}){0,5})([\w$]{2,80})\s?(?:<[^>\n]{1,80}>\s?)?\((?=\s{0,40}[\w$({\[])")
_LOOKS = re.compile(r"^(?:find\w*|get\w*|fetch\w*|load\w*|count|first|one|exists|aggregate|select|query|require\w*|assert\w*|ensure\w*|verify\w*|check\w*|validate\w*|authorize\w*|has[A-Z]\w*|can[A-Z]\w*|is[A-Z]\w*|(?:user|member)[A-Z]\w*|maybeSingle|single|where)$")
_STOPS = re.compile(r"(?i)OrThrow$|OrFail$|And(?:Check|Verify|Assert|Require)|^(?:require|assert|ensure|verify|validate|authorize)|^check\w*(?:access|permission|member|owner)")
_ONE_NAME = re.compile(r"(?<![\w$.\"'])([A-Za-z_$][\w$]{0,60}(?:\??\.[A-Za-z_$][\w$]{0,60}){0,4})(?![\w$]*\s?[(:.]|[\"'])|(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?=\s?[,}])")
_KEEPS = re.compile(r"(?:(?:const|let|var)\s{1,9})?([A-Za-z_$][\w$]{0,60}|\{[^{}\n]{1,200}\}|\[[^\[\]\n]{1,200}\])\s{0,9}(?::[^=;\n]{1,80})?=\s{0,40}(?:\(?\s?await\s{1,20})?$")


_GIVEN_BACK = re.compile(r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]{0,60})\s?(?::[^=\n]{1,80})?=\s?await\s+((?:[\w$]{1,60}\??\.\s{0,40}){0,5}[\w$]{2,80})\s?(?:<[^>\n]{1,80}>\s?)?\(")
_PARSES = re.compile(r"(?i)(?:json|formdata|text|body|parse|parseAsync|safeParse|safeParseAsync|validate\w*|valid|input|payload|params|query)$|\b(?:req|request|event|ctx)\.")
_VERIFIES = re.compile(r"(?i)verif\w{0,60}$")


def vouched(code: str, touches, before: dict[str, int] | None = None) -> dict[str, int]:
    """The IDs out of the request that the code has looked up together with who is asking, and where it stopped if nothing was found:

        const member = await db.userTeam.findUnique({ where: { userId_teamId: { userId, teamId } } })
        if (!member) return res.status(401).end()                 // from here on teamId is a team of theirs,
        const doc = await db.document.findUnique({ where: { id: docId, teamId } })
        if (!doc) return res.status(404).end()                    // and docId a document of that team

    {expression: where it is known}. before: what was known when this code was called. Nothing is run."""
    calls = []
    known: dict[str, int] = dict(before or {})
    for m in itertools.islice(_GIVEN_BACK.finditer(code), 100):  # the ID of a row that the server gave back is not one the visitor sent
        if not _PARSES.search(m.group(2)):
            for field in ("id", "_id", "uuid", *(("sub", "email", "userId", "uid") if _VERIFIES.search(m.group(2)) else ())):
                known[f"{m.group(1)}.{field}"] = m.end()
    for m in itertools.islice(_LOOKED_UP.finditer(code), 400):
        if not _LOOKS.match(m.group(2)):
            continue
        end = _until(code, m.end() - 1, 4000)
        args = code[m.end():end - 1]
        if not (1 < len(args) < 4000) or "=>" in args[:200]:
            continue
        ids = {one.replace("?.", ".") for g in itertools.islice(_ONE_NAME.finditer(args), 60) for one in (g.group(1) or g.group(2),) if one and touches(one)}
        if ids:
            calls.append((m, end, args, ids))
    for _ in range(4):
        before = len(known)
        for m, end, args, ids in calls:
            fresh = ids - known.keys()
            if not fresh or len(fresh) > 6:
                continue

            def theirs(value: str, at: int = m.start()) -> bool:
                return touches(value) and not any(k == value.strip().replace("?.", ".") and pos <= at for k, pos in known.items())

            if not (names_whose([args], theirs) or any(pos <= m.start() and re.search(rf"(?<![\w$.]){re.escape(k)}(?![\w$])", args.replace("?.", ".")) for k, pos in known.items())):
                continue
            stop = _stopped(code, m, end)
            if stop:
                for name in fresh:
                    known[name] = stop
        if len(known) == before:
            break
    return known


def _stopped(code: str, m: re.Match, end: int) -> int:
    """Where the code turns back when a lookup found nothing, or 0 when it goes on all the same."""
    if _STOPS.search(m.group(2)):
        return end
    lead = code[max(0, m.start() - 160):m.start()]
    if re.search(r"\bif\s?\(\s?!\s?\(?\s?(?:await\s{1,9})?$", lead):
        return end
    kept = _KEEPS.search(lead)
    if not kept and code[m.start() - 1:m.start()] == ".":  # const row = await db.select().from(t).where(…).get()
        chain = _chain(code, m.start() - 1)
        begin = code.rfind(chain, 0, m.start()) if chain else -1
        kept = _KEEPS.search(code[max(0, begin - 160):begin]) if begin > 0 else None
    if not kept:
        return 0
    names = [n for n in re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"(?<![\w$])[\w$]{1,80}\s?:", "", kept.group(1))) if n not in ("error", "err", "status")][:4]
    for n in names:
        asked = re.search(rf"(?<![\w$.])(?:!\s?{re.escape(n)}(?![\w$])|{re.escape(n)}(?:\??\.length)?\s?(?:===?|<)\s?(?:null|undefined|false|0|1)\b)", code[end:end + 1500])
        if asked and re.search(r"\b(?:return|throw|redirect|notFound|next\(|raise|abort|res\.|continue)", code[end + asked.end():end + asked.end() + 400]):
            return end + asked.end()
    return 0


def by_a_vouched(said: str, known: dict[str, int], at: int) -> bool:
    """Whether one of these IDs goes along in what a record is looked up by."""
    said = said.replace("?.", ".")
    return any(pos <= at and re.search(rf"(?<![\w$.]){re.escape(k)}(?![\w$]*\s?[(:.])", said) for k, pos in known.items())


_NOT_A_CHECK = re.compile(r"(?i)^(?:\w*log\w*|track\w*|audit\w*|notify\w*|send\w*|emit\w*|publish\w*|capture\w*|create\w*|insert\w*|add\w*|push|set\w*|update\w*|delete\w*|remove\w*|enqueue\w*|schedule\w*|invalidate\w*|revalidate\w*|json|send|render\w*)$")
_BY_SECRET = re.compile(r"(?i)(?<![\w$])[\"']?(?:\w{0,30}token|secret|signature|share_?(?:id|key|slug|token)|access_?key|magic_?link|invite_?code)[\"']?\s?[:,}]")
_SHARED_PATH = re.compile(r"(?i)(?:^|[/\s])(?:public|_?shared?\+?|embed|s|p|r|accept-invite|invites?|invitations?|unsubscribe|view)(?:/|$)|[bB]y(?:Share|Public|Invite)?(?:Token|ShareLink\w*)\(?|share[-_.]?link")


def by_a_secret(selector: str, where: str) -> bool:
    """{ id, token }: who knows the token may, as with a link that is shared on purpose; the page such a link leads to is read without a sign-in."""
    return bool(_BY_SECRET.search(selector) or _SHARED_PATH.search(where) and not re.search(r"(?i)\b(?:DELETE|PUT|PATCH|POST|mutation)\b", where))


_KEYWORDS = frozenset(("if", "for", "while", "switch", "return", "catch", "function", "await", "async", "new", "typeof"))


def uses_who(code: str, who: tuple[str, ...], sent: set[str], given) -> bool:
    """Whether a function that is told who is asking looks something up with that and the record, or compares the two:
    `getEnvelope({ id: attachment.envelopeId, userId })`, `authorizedConversation(actor, conversationId)`, `note.userId !== userId`.
    given: (name, value) of everything it gives a name to."""
    names = set(who)
    for lhs, rhs in given:  # const { id, userId } = options
        if rhs.strip(" ;\n") in names and lhs.lstrip()[:1] == "{":
            names.update(n for n in re.findall(r"[A-Za-z_$][\w$]*", lhs) if _IS_PERSON.fullmatch(n))
    if len(names) > 40 or not names:
        return False
    said = re.compile(rf"(?<![\w$.])(?:{'|'.join(re.escape(n) for n in sorted(names))})(?![\w$])(?!\s?:)")
    others = (set(sent) - {n for n in names if _IS_PERSON.fullmatch(n)}) | {n for lhs, _ in given for n in re.findall(r"[A-Za-z_$][\w$]*", lhs)}
    for m in itertools.islice(_LOOKED_UP.finditer(code), 200):
        if m.group(2) in _KEYWORDS or _NOT_A_CHECK.match(m.group(2)):
            continue
        args = code[m.end():_until(code, m.end() - 1, 4000) - 1]
        if "=>" in args[:200] or not said.search(args):
            continue
        rest = said.sub(" ", args)
        if any(n in others or n in names and n not in who for n in re.findall(r"(?<![\w$.])[A-Za-z_$][\w$]*(?!\s?:)", rest)) or len(set(said.findall(args))) > 1:
            return True
    for m in itertools.islice(_COMPARES.finditer(code), 100):
        near = code[max(0, m.start() - 80):m.end() + 80].split("\n")
        line = next((x for x in near if _COMPARES.search(x) and said.search(x)), "")
        if line and re.search(r"[\w$\])]\??\.\w{0,40}(?:Id|ID|_id|By|_by|user|owner|author)\b", said.sub(" ", line)):
            return True
    return False


def asked_after(code: str, m: re.Match, touches) -> bool:
    """A record that is looked up by its ID and checked afterwards, before anything is done with it:
    `const attachment = await find(id); const doc = await findMine({ id: attachment.docId, userId, teamId }); if (!doc) throw …`"""
    kept = re.search(r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s?(?::[^=\n]{1,80})?=\s?(?:await\s)?[\w$.\s]{0,120}$", code[max(0, m.start() - 200):m.start()])
    if not kept:
        return False
    row = re.compile(rf"(?<![\w$.]){re.escape(kept.group(1))}\??\.[\w$]{{1,60}}")
    for c in itertools.islice(_LOOKED_UP.finditer(code, m.end()), 60):
        if _NOT_A_CHECK.match(c.group(2)) or c.group(2) in _KEYWORDS:
            continue
        args = code[c.end():_until(code, c.end() - 1, 2500) - 1]
        if row.search(args) and "=>" not in args[:120] and names_whose([row.sub("0", args)], touches):
            return True
    return False
