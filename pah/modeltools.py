"""What a language model may start through the tools an app gives it: a tool whose statement the model writes is run with the app's own rights,
and whoever talks to the model, or wrote a page it reads, decides what the statement says."""

from __future__ import annotations

import itertools
import re

from .appsec import R_PROMPT, SINK_JS, SINK_PY, Taint, _call_args, _close, _fn_span, _js_taint, _py_def_span, _py_params, _py_taint, _split_args

_TOOL_JS = re.compile(r"(?<![\w$.])(?:tool|dynamicTool|createTool|defineTool|zodFunction|betaZodTool|new\s+(?:DynamicStructuredTool|DynamicTool|FunctionTool))\s?(?:<[^<>\n]{0,200}>)?\(")
_RUNS_JS = re.compile(r"(?<![\w$.])(?:execute|func|handler|run|function)\s?(?::\s?(?:async\s?)?(?:function\s?(?:[\w$]{1,60}\s?)?)?(?=\(|[\w$]{1,60}\s?=>)|(?=\())")
_TOOL_PY = re.compile(r"(?m)^[ \t]*@(?:\w{1,40}\.)?(?:function_tool|tool|tool_plain|ai_function|kernel_function|beta_tool|llm_tool|register_tool|register_for_llm)\b[^\n]*\n(?:[ \t]*[@)][^\n]*\n|[ \t]+(?![ \t@)])[^\n]*\n){0,12}?(?=[ \t]*(?:async[ \t]+)?def\b)")
_DEF = re.compile(r"([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*(?=\()")
_CALLED_JS = re.compile(r"(?:const|let|var)\s{1,9}(\{[^{}\n]{0,200}\}|[\w$]{1,60})\s?=\s?JSON\.parse\(\s?[\w$.?!\[\]]{0,120}(?:\.function|[tT]ool_?[cC]all\w{0,10}|\bcall|\btool)(?:\[\d\])?\??\.(?:arguments|input|args)\b"
                        r"|(?:const|let|var)\s{1,9}(\{[^{}\n]{0,200}\}|[\w$]{1,60})\s?=\s?[\w$.?!\[\]]{0,120}?(?:[tT]ool_?[cC]alls?|toolUse|tool_use|\bblock)(?:\[\d\])?\??\.(?:args|input)\b")
_CALLED_PY = re.compile(r"(?m)^[ \t]*(\w{1,60})[ \t]*=[ \t]*(?:json\.loads\([ \t]*[\w.\[\]]{0,120}\.arguments[ \t]*\)|[\w.\[\]]{0,120}?(?:tool_?calls?|tool_use|block|call)(?:\[\d\])?\.(?:args|input)\b)")
# .execute( of a tool or a query builder is no statement; .query( of a pool is one
_DATABASE = re.compile(r"(?i)(?:\b|_|\.)(?:db|pool|sql|conn\w*|client|prisma|knex|session|cur|cursor|engine|pg|mysql|postgres|sqlite\w*|tx|trx|database|sequelize|data_?source|duckdb|bigquery|clickhouse|warehouse|neon)\s?(?:\(\))?\??$")
_STATEMENT = re.compile(r"\.(?:query|execute|executescript|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|exec|prepare|run|all)\s?\($")
_WRAPPED = re.compile(r"^\s*(?:sql\.raw|sql\.unsafe|sql|text|sa\.text|sqlalchemy\.text|Prisma\.raw|String|str)\s?\(")
# the statement is looked at before it is run, or only one of a few can be chosen
_HELD = re.compile(r"(?i)\ballow(?:ed|list)?\w*|\bwhitelist|\bread_?only\b|\bparse\w*[sS](?:ql|tatement)|sqlglot|node-sql-parser|pgsql-ast|\bvalidate\w*\s?\(|\bassert\w*\s?\(|\bcheck(?!_output|_call)\w*\s?\(|\bis_?safe\w*\s?\(|\bsandbox\w*|\be2b\b|\bdocker\s(?:run|exec)\b|\bdocker\.from_env|\bDockerClient\b|\bcontainers\.run\b|\bisolated-vm\b|\bneedsApproval\b|\bconfirm\w*\s?\(|\bapprov\w*")


def _first(arg: str) -> str:
    parts = _split_args(arg)
    return parts[0].strip() if parts else ""


def _whole_statement(first: str, taint: Taint) -> bool:
    """Whether what is run is the model's text itself or has it pasted in; `$1` with the value beside it does not."""
    for _ in range(3):
        w = _WRAPPED.match(first)
        if not w:
            break
        first = first[w.end():].rstrip(") \n\t;")
    if re.fullmatch(r"[\w$.?!\[\]'\"]{1,120}", first):
        return first[:1] not in "\"'`" and taint.touches(first)
    return bool(re.search(r"\$\{|^[rR]?[fF]['\"]|['\"`]\s*\+|%\s*[\w(]|\.format\(", first)) and taint.touches(first)


def _runs(text: str, start: int, end: int, taint: Taint, py: bool):
    """(place, "SQL" or "a command or code") of what is run with the model's words in it."""
    body = text[start:end]
    for m in itertools.islice((SINK_PY if py else SINK_JS).finditer(body), 60):
        said = m.group()
        if said.rstrip()[-1:] != "(":
            continue
        statement = bool(_STATEMENT.search(said)) and said.lstrip().startswith(".")
        if statement and not _DATABASE.search(body[max(0, m.start() - 60):m.start()]):
            continue
        if re.match(r"(?:Markup|mark_safe|render_template|document)", said.strip(".")):
            continue
        if _whole_statement(_first(_call_args(text, start + m.end() - 1, py)), taint):
            yield start + m.start(), "SQL" if statement else "a command or code"


def _tools(src):
    """(start, end, names the model fills in) of every function that is given to the model as a tool."""
    text = src.text
    if src.lang == "js":
        for m in itertools.islice(_TOOL_JS.finditer(text), 100):
            end = _close(text, m.end() - 1)
            for r in itertools.islice(_RUNS_JS.finditer(text, m.end(), end), 5):
                if span := _fn_span(text, r.end()):
                    yield span[0], span[1], tuple(re.findall(r"[A-Za-z_$][\w$]*", re.sub(r":\s*[\w$.<>\[\]|]{1,80}(?=\s*[,})]|$)", "", span[2])))[:20]
                    break
    else:
        for m in itertools.islice(_TOOL_PY.finditer(text), 100):
            d = _DEF.match(text, m.end())
            if d:
                start, end, params = _py_def_span(text, d)
                yield start, end, tuple(p for p in _py_params(params) if p not in ("self", "cls", "ctx", "context"))


def model_tools(src, out) -> None:
    """execute: async ({ statement }) => db.execute(sql.raw(statement))"""
    py, text = src.lang == "py", src.text
    if src.lang not in ("js", "py") or src.client or "tool" not in text.lower():
        return
    if py or "mcp" in text.lower() or "modelcontextprotocol" in text:
        from .surfaces.pytools import ANY_TOOL
        from .surfaces.servertools import at_risk

        told, held = set(), _HELD.search(text)
        for at, what, name, whole in at_risk(text, "x.py" if py else "x.ts", ANY_TOOL)[0]:
            if what in told or whole and (what == "file" or held) or what == "sql" and held:
                continue
            told.add(what)
            out.add(R_PROMPT, "medium", src, at, f"the model writes {'SQL' if what == 'sql' else 'a command or code'} in a tool call and the app runs it with its own rights: a message to the model, or a page it reads, decides what is run" if whole or what in ("sql", "code") else
                    f"the model writes {name}, and the tool puts it into a shell command: a page or message the model has read can add a command of its own" if what == "shell" else
                    f"the model writes {name}, and the tool opens that file without checking that it stays in its folder: ../../.ssh/id_rsa is a file name too")
        if told:
            return
    for start, end, names in () if py else _tools(src):
        if not names or _HELD.search(text[max(0, start - 1500):end]) and _HELD.search(text[start:end] + _above(text, start)):
            continue
        taint = (_py_taint if py else _js_taint)(text[start:end], names)
        for at, what in _runs(text, start, end, taint, py):
            out.add(R_PROMPT, "medium", src, at, f"the model writes {what} in a tool call and the app runs it with its own rights: a message to the model, or a page it reads, decides what is run")
            return
    for m in itertools.islice((_CALLED_PY if py else _CALLED_JS).finditer(text), 30):
        said = next(g for g in m.groups() if g)
        names = tuple(re.findall(r"[A-Za-z_$][\w$]*", said))
        end = min(len(text), m.end() + 4000)
        if _HELD.search(text[m.end():end]):
            continue
        for at, what in _runs(text, m.end(), end, Taint(src.lang, names), py):
            out.add(R_PROMPT, "medium", src, at, f"the model writes {what} in a tool call and the app runs it with its own rights: a message to the model, or a page it reads, decides what is run")
            return


def _above(text: str, start: int) -> str:
    """The settings of the tool the function belongs to: `needsApproval: true` beside its execute."""
    opened = max(text.rfind("tool(", 0, start), text.rfind("Tool(", 0, start), text.rfind("tool", max(0, start - 300), start))
    return text[max(opened, start - 1500):start] if opened >= 0 else ""
