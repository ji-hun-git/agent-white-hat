"""What a route's own description of its input says about one field: `.input(apiFindOne)` of tRPC with a schema that another file holds,
`zValidator("json", Body)` of Hono, `schema: { params: { … format: "uuid" } }` of Fastify. A field that is a number, a UUID, one of a list or
matches a pattern names no file and no command of the visitor's choice."""
from __future__ import annotations

import itertools
import re

from .appsec import _call_args
from .elsewhere import _apart, _whole

_INPUT = re.compile(r"\.\s{0,9}input\s{0,9}\(|\b(?:zValidator|sValidator|vValidator|validator)\s{0,9}\(\s{0,9}['\"]\w{1,20}['\"]\s{0,9},|\b(?:validateBody|validateQuery|validateParams|validateRequest|validate)\s{0,9}\(")
_ROUTE = re.compile(r"\.\s{0,9}(?:get|post|put|patch|delete|route|register)\s{0,9}(?:<[^()\n]{0,200}>\s{0,9})?\(")
_NARROW = re.compile(r"\.\s{0,40}(?:regex|enum|uuid|guid|number|int|bigint|boolean|cuid2?|ulid|nanoid|literal|nativeEnum|picklist|slug|matches|valid|date)\s{0,9}\(")
_JSON_NARROW = re.compile(r"\bformat\s{0,9}['\"]?\s{0,9}:\s{0,9}['\"](?:uuid|date|date-time|int\w*|ipv[46])['\"]|\b(?:pattern|enum)\s{0,9}['\"]?\s{0,9}:|\btype\s{0,9}['\"]?\s{0,9}:\s{0,9}['\"](?:integer|number|boolean)['\"]")
_BUILT_ON = re.compile(r"\s{0,40}([A-Za-z_$][\w$]{0,80})\s{0,40}\.\s{0,40}(?:pick|omit|extend|safeExtend|merge|partial|required|refine|superRefine|strict|and|or|optional)\b")


def _definition(name: str, text: str) -> str:
    m = re.search(rf"(?<![\w$.])(?:const|let|var)\s{{1,9}}{re.escape(name)}\s{{0,9}}(?::[^=\n]{{1,120}})?=\s{{0,40}}", text)
    return _whole(text, m.end()) if m else ""


def schema(name: str, text: str, project, depth: int = 0) -> str:
    """The text of a schema with that of the ones it is built on, from this file or the one that gives it out."""
    said = _definition(name, text)
    if not said and re.search(rf"\b{re.escape(name)}\b", text):
        home = next((s.text for s in project.srcs.values() if s.lang == "js" and not s.test and name in s.text and re.search(rf"\bexport\s{{1,9}}(?:const|let)\s{{1,9}}{re.escape(name)}\b", s.text)), "")
        said, text = _definition(name, home) if home else "", home
    if said and depth < 4 and (base := _BUILT_ON.match(said)) and base.group(1) not in ("z", "v", "yup", "joi", "Joi", name):
        said += "\n" + schema(base.group(1), text, project, depth + 1)
    return said


def restricted(field: str, body: str, whole: str, project) -> bool:
    """Whether the description that stands before this handler leaves the field only values that hold no path and no command."""
    at = whole.find(body) if body else -1
    if at <= 0:
        return False
    before = whole[max(0, at - 6000):at]
    n = re.escape(field)
    said = next(reversed([*_INPUT.finditer(before)]), None)  # the last one: the one this handler is given
    if said:
        opened = said.start() + said.group().index("(")
        given = _call_args(before, opened)
        after = before[opened + len(given) + 2:]
        if len(after) > 600 or re.search(r"\bprocedure\b|\w[pP]rocedure\b", after):
            return False
        given = given[len(said.group()) - said.group().index("(") - 1:].strip()
        named = re.match(r"([A-Za-z_$][\w$]{0,80})\s{0,9}(?:[,)]|$)", given)
        text = schema(named.group(1), whole, project) if named else given
        kinds = [_apart(_whole(text, m.end()), ",")[0] for m in itertools.islice(re.finditer(rf"(?<![\w$.])['\"]?{n}['\"]?\s{{0,9}}:(?!\s{{0,40}}true\b)\s{{0,40}}", text), 10)]
        return bool(kinds) and all(re.match(r"\s*(?:z|v|yup|joi|Joi|t)\b", k) and _NARROW.search(k) for k in kinds)
    route = next(reversed([*_ROUTE.finditer(before)]), None)
    if not route or not re.search(r"\bschema\s{0,9}:", before[route.end():]):
        return False
    options = before[route.end():]
    kinds = [_apart(_whole(options, m.end()), ",")[0] for m in itertools.islice(re.finditer(rf"(?<![\w$.])['\"]?{n}['\"]?\s{{0,9}}:\s{{0,40}}(?=\{{)", options), 10)]
    return bool(kinds) and all(_JSON_NARROW.search(k) for k in kinds)
