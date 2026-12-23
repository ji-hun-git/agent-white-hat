"""Records looked up by an ID, in the ways libraries write it that have no method of their own for it: SQL written out, query builders
(Knex, Kysely, Drizzle, Supabase with a service key), document stores (Firestore), and Python's Peewee, Tortoise, Beanie and SQLAlchemy.

    SELECT * FROM invoices WHERE id = $1        knex('invoices').where({ id })         db.select().from(invoices).where(eq(invoices.id, id))
    db.collection('invoices').doc(id).get()     Invoice.get_by_id(invoice_id)          session.query(Invoice).get(invoice_id)

Each comes with the statement around it, so that whoever asks can see whether it also names an owner. Nothing is run."""
from __future__ import annotations

import re

from .whose import names_whose

_SQL = re.compile(r"(?i)([\"'`]{1,3})\s{0,40}(select|update|delete)\s(?=[^;]{0,2000}?\bwhere\b)")
_TABLE = re.compile(r"(?i)\b(?:from|update)\s{1,20}(?:only\s{1,9})?[\"`\[]?(?:\w{1,60}[\"`\]]?\.[\"`\[]?)?(\w{1,60})")
_BY_ID = re.compile(r"(?i)(?:^|[\s(.\"`\[])(?:id|uuid|pk|slug|\w{1,40}_id)[\"`\]]?\s{0,9}=\s{0,9}(?:\$\d|\?|%s|%\(\w{1,40}\)s|:\w{1,40}|@\w{1,40}|\$\{|\{|['\"]?\s?\+)")
_COLUMN = re.compile(r"(?i)\b(\w{2,40})_id[\"`\]]?\s{0,9}=(?!=)")
_AN_ID = re.compile(r"(?i)(?:\bid|\buuid|_id|[a-z]Id|_by|_no|\bowner)[\"`\]]?\s{0,9}=(?!=)")
# Words that say whose a record is. Only the part after FROM counts: SELECT id, user_id FROM … asks for it and compares nothing.
WHOSE = re.compile(r"(?i)(?<![a-z])(?:user|owner|author|creator|created_?by|tenant|org|organi[sz]ation|team|account|workspace|customer|member|uid|belongs|email|session|share|public|published|token|current_?user|viewer|auth)"
                   r"(?:_?id|s|ed|ship|_?token)?(?![a-z])|(?<=[a-z])(?:User|Owner|Author|Tenant|Org|Team|Account|Workspace|Customer|Member)(?:Id|ID|s)?(?![a-z])")
_BUILDERS = (
    # knex('invoices').where({ id }), .where('id', x), .where('id', '=', x), .eq('id', x) of a Supabase client with every right
    re.compile(r"\.\s?(?:where|andWhere|filter)\s?\(\s{0,20}(?:\{\s{0,20}(?:id|_id|uuid|slug)\b|[\"'`](?:\w{1,40}\.)?(?:id|_id|uuid|slug)[\"'`]\s?,)"),
    re.compile(r"\.\s?(?:where|filter)\s?\(\s{0,20}\(?\s?(?:eq|sql\.eq)\s?\(\s?[\w$.]{1,80}\.(?:id|uuid|slug)\s?,"),
    re.compile(r"\.\s?eq\s?\(\s?[\"'`](?:id|uuid|slug)[\"'`]\s?,"),
    re.compile(r"\.\s?(?:doc|document)\s?\((?=\s?[\w$.\[\]`{}]{2,120}\s?\))"),
)
_ADMIN_CLIENT = re.compile(r"(?i)(?:admin|service)\w{0,20}$")
_PY = (
    re.compile(r"\bquery\(\s?(?:\w{1,40}\.)?(\w{1,60})\s?\)\s?\.\s?get\(\s?"),
    re.compile(r"(?<![\w.])([A-Z]\w{0,60})\s?\.\s?(?:get_by_id|get_or_none|get_or_404|get|find_one|find_by_id|fetch_one|objects\.aget|aget)\(\s?(?!['\"])(?=(?:(?:id|pk|uuid|_id|slug)\s?=\s?|\1\.(?:id|pk|uuid|slug)\s?==\s?|(?:PydanticObjectId|ObjectId|int|str|UUID)?\(?[a-z_]\w{0,40}\)?\s?\)))"),
    re.compile(r"(?<![\w.])([A-Z]\w{0,60})\s?\.\s?(?:select|filter|find|objects)\s?(?:\([^()\n]{0,80}\))?\s?\.?\s?(?:where|filter|first)?\(\s?(?=(?:id|pk|uuid)\s?=\s?|\1\.(?:id|pk|uuid)\s?==\s?)"),
)
_CHANGES = re.compile(r"(?i)\b(?:update|delete|destroy|remove|del|set|patch|replace)\s?\(")
_LEFT_AFTER = re.compile(r"\s{0,60}\??\.\s?[\w$]{1,40}\s?(?=\()|\s{0,60}\??\.\s?[\w$]{1,40}|\s?!")

_BEGINS = re.compile(r"\n[^\S\n]*(?=(?:const|let|var|return|await|if|for|try|async)\b|[\w, ]{1,60}\s=\s|[)}])")


def _closed(text: str, opened: int, limit: int = 4000) -> int:
    depth, i, end = 0, opened, min(len(text), opened + limit)
    while i < end:
        c = text[i]
        if c in "\"'`":
            j = text.find(c, i + 1, end)
            while j > 0 and text[j - 1] == "\\":
                j = text.find(c, j + 1, end)
            if j < 0:
                return end
            i = j
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth <= 0:
                return i + 1
        i += 1
    return end


def _statement(text: str, at: int) -> tuple[int, int]:
    """Where the statement around a call begins and ends: the chain it stands in, on as many lines as that takes."""
    begin = max(text.rfind(";", 0, at), text.rfind("{\n", 0, at), text.rfind("\n\n", 0, at), at - 600, -1) + 1
    for m in _BEGINS.finditer(text, begin, at):
        begin = m.end()
    end = at
    for _ in range(40):
        opened = text.find("(", end, end + 200)
        if end == at:
            end = _closed(text, opened) if opened >= 0 else at
            continue
        more = _LEFT_AFTER.match(text, end)
        if not more:
            break
        end = _closed(text, more.end()) if text[more.end():more.end() + 1] == "(" else more.end()
    return begin, max(end, at)


def lookups(body: str, python: bool, touches, full_rights: frozenset[str] | set[str] = frozenset()):
    """(position, what is looked up, whether it is changed, the statement without the name of what is looked up) for each record that is
    found by an ID out of the request. touches(expression): whether request data is in it. full_rights: names of database clients made with a key
    that no row rule holds back."""
    for m, _ in zip(_SQL.finditer(body), range(60), strict=False):
        quote = m.group(1) if m.group(1) in ("'''", '"""') else m.group(1)[-1]
        end = body.find(quote, m.end())
        if end < 0 or end - m.end() > 6000:
            continue
        said = body[m.start(2):end]
        where = re.search(r"(?i)\bwhere\b", said)
        table = _TABLE.search(said)
        if not where or not table or not _BY_ID.search(said[where.end():]):
            continue
        opened = max(body.rfind("(", max(0, m.start() - 60), m.start() + 1), -1)
        given = body[end:_closed(body, opened)] if opened >= 0 else body[end:end + 300].split("\n\n")[0]
        if not given.strip("\"'`) ;\n") and not re.search(r"\$?\{", said):  # const sql = '…'; the values follow where it is used
            given = body[end:end + 400].split("\n\n")[0]
        held = " ".join(re.findall(r"\$?\{([^{}\n]{1,200})\}", said[where.end():]))
        if touches(given) or held and touches(held):
            # JOIN customers c ON c.id = i.customer_id shows a name and compares nothing with who asks
            after = said[where.end():] + " ".join(on for on in re.findall(r"(?is)\bon\b(.{1,300}?)(?=\bjoin\b|\bwhere\b|\bon\b)", said[table.end():where.end()]) if re.search(r"\$\d|\?|%s|%\(|(?<!:):\w|@\w|\{", on))
            if len(_AN_ID.findall(after)) > 1 and names_whose([*re.split(r"[,\[\]()]", given), *held.split(" "), given], touches):
                after += " owner_id"  # WHERE id = $1 AND patient_id = $2, and the second one is not the visitor's to choose
            for column in _COLUMN.findall(after)[:8]:  # WHERE company_id = $1, and values = [query.companyId], which the server filled in
                name = column.split("_")[0].lower() + "".join(w.capitalize() for w in column.split("_")[1:])
                if any(not touches(v) for v in re.findall(rf"[\w$.]{{1,80}}\.{re.escape(name)}(?:Id|ID)\b|[\w.]{{1,80}}\.{re.escape(column)}_id\b", body)[:20]):
                    after += " owner_id"
            yield m.start(), table.group(1), m.group(2).lower() != "select", after
    if python:
        for rx in _PY:
            for m, _ in zip(rx.finditer(body), range(40), strict=False):
                a, b = _statement(body, m.end() - 1)
                args = body[m.end():_closed(body, body.rfind("(", m.start(), m.end()))]
                if touches(args):
                    said = body[a:b]
                    yield m.start(), m.group(1), bool(_CHANGES.search(said)), said.replace(m.group(1), " ")
    for n, rx in enumerate(_BUILDERS):
        if python and n in (1, 3):
            continue
        for m, _ in zip(rx.finditer(body), range(40), strict=False):
            a, b = _statement(body, m.start() + 1)
            said = body[a:b]
            opened = body.find("(", m.start())
            if not touches(body[opened:_closed(body, opened)]):
                continue
            made = re.search(r"(?:\bfrom|\binto|\bcollection|\bupdate|\bdelete|\bdeleteFrom|\bupdateTable|\bselectFrom|\btable|\b(?:knex|db|trx|qb))\s?\(\s?[\"'`]?([\w$.]{2,60})[\"'`]?\s?\)", said)
            if not made:
                continue
            client = re.search(r"([\w$]{1,80})(?:\s?\([^()\n]{0,80}\))?\)?$", re.split(r"\s?\.\s?(?:from|from_|schema|table)\s?\(", said)[0].strip())
            if n == 2 and not (client and (client.group(1) in full_rights or _ADMIN_CLIENT.search(client.group(1)))):
                continue
            name = made.group(1)
            yield m.start(), name.split(".")[-1], bool(_CHANGES.search(said) or re.search(r"\b(?:deleteFrom|updateTable)\b", said)), said.replace(name, " ")
