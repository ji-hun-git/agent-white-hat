"""What a request reaches in the code of an app: a command, a file or an address of the server (PAH-W015).

The route seldom does it itself. It hands the name to `capture()` in another file, and that one runs the command. So every function of
the app is read once for what its parameters reach, and a call is judged by what stands behind the name. The other way round, a check
counts only when it looks at the value that is used: a list of allowed file types says nothing about the address of a picture."""
from __future__ import annotations

import itertools
import posixpath
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from functools import lru_cache

from .appsec import _JS_CLASS, NOT_HELPER, PY_DEF, R_REACH, _call_args, _close, _interpolations, _js_taint, _py_def_span, _py_taint, _split_args, _top_level, assigns, js_functions

_RUN_JS = re.compile(r"(?<![\w$.])(?:(?:child_process|childProcess|cp)\.)?(exec|execSync|execAsync|execPromise|spawn|spawnSync|execFile|execFileSync|execa|execaSync|execaCommand|execaCommandSync|eval)\s*\(|\bnew\s+(Function)\s*\(|\b(?:shell|shelljs|sh)\.(exec)\s*\(")
_RUN_PY = re.compile(r"\bos\.(system|popen)\s*\(|\b(?:subprocess|sp)\.(run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(|(?<![\w.])(eval|exec)\s*\(|\b(create_subprocess_shell|create_subprocess_exec)\s*\(")
_FILE_WORDS = "readFile|readFileSync|createReadStream|createWriteStream|unlink|unlinkSync|rm|rmSync|writeFile|writeFileSync|appendFile|appendFileSync|copyFile|copyFileSync|cp|cpSync|rename|renameSync|readdir|readdirSync|rmdir|rmdirSync|opendir"
_FILE_JS = re.compile(rf"\b(?:fs|fsp|fse|fsPromises|fs\.promises)\.({_FILE_WORDS})\s*\(|\bres\s*\.\s*(sendFile|download)\s*\(|\bBun\.file\s*\(")
_FILE_PY = re.compile(r"(?<![\w.])(open|send_file|FileResponse)\s*\(|\bos\.(remove|unlink|rename|replace|rmdir|removedirs|listdir)\s*\(|\b(?:shutil\.(?:rmtree|copy|copy2|copyfile|copytree|move)|aiofiles\.open)\s*\(")
_BY_PATH = re.compile(r"(?<=[\w)])\.(?:read_text|read_bytes|write_text|write_bytes|unlink|iterdir|open)\s*\(")  # (ROOT / name).read_text()
_CALL_JS = re.compile(r"(?<![\w$.])(fetch|\$fetch|got|needle|request|ofetch|ky|nodeFetch|node_fetch|undiciFetch)\s*\(|\b(?:axios|superagent|got|ky|needle|undici)(?:\.(?:get|post|put|request|head|patch|stream|fetch))?\s*\(|\bhttps?\.(?:get|request)\s*\(|\b\w{0,30}[pP]age\.(?:goto)\s*\(|"
                      # libraries that fetch the address they are given: feeds, previews of links, pictures, pages, documents
                      r"\.(?:parseURL|fromURL|fromUrl|loadFromURL)\s*\(|(?<![\w$.])(?:getLinkPreview|getPreviewFromContent|unfurl|ogs|openGraphScraper|openGraph|fetchSiteMetadata|urlMetadata|metascraper|extractFromUrl|oembed|probeImageSize|probe|axiosRetry|"
                      r"downloadImage|loadImage|gotScraping|fetchWithTimeout|crawl|scrapeUrl|ytdl|parseFeed|feedparser)\s*\(|\b(?:Jimp|Parser|JSDOM|feed\w{0,10}|rss\w{0,10}|parser)\.(?:read|fromURL|parseURL|load)\s*\((?=\s*(?:[\w$.]{0,60}(?:url|link|address|href|feed|src)\b))")
_CALL_PY = re.compile(r"\b(?:requests|httpx|client|session)\.(?:get|post|put|head|request|stream)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|\bpage\.goto\s*\(|\b(?:feedparser\.parse|newspaper\.Article|trafilatura\.fetch_url|pd\.read_(?:csv|json|html|excel|xml|parquet)|wget\.download|"
                      r"opengraph\w*\.(?:OpenGraph|parse_page)|(?:WebBaseLoader|UnstructuredURLLoader|RecursiveUrlLoader|AsyncHtmlLoader|SitemapLoader)|metadata_parser\.MetadataParser|yt_dlp\w*\.\w{0,20}extract_info|cv2\.VideoCapture)\s*\(")
_CAST = re.compile(r"\b(?:Number|parseInt|parseFloat|BigInt|int|float|UUID)\s*\(")
_CASTS = re.compile(r"\b(?:Number|parseInt|parseFloat|BigInt|int|float|UUID)\s*\([^()\n]{0,200}\)")

# Other names for the same things: const run = promisify(exec), import { readFile } from 'fs/promises', async with httpx.AsyncClient() as http.
_PROMISED = re.compile(r"(?:const|let|var)\s+([\w$]{1,60})\s*=\s*(?:util\.)?promisify\(\s*(?:[\w$]{1,40}\.)?(exec)\s*\)")
_NAMED_JS = re.compile(r"\{([^{}]{1,600})\}\s*(?:from\s*|=\s*(?:await\s+)?(?:require|import)\s*\(\s*)['\"](?:node:)?(fs|fs/promises|child_process)['\"]")
_CLIENT_PY = re.compile(r"\b(?:httpx\.(?:Async)?Client|aiohttp\.ClientSession|requests\.Session)\s*\([^\n]{0,200}?\)\s*as\s+(\w{1,40})|\b(\w{1,40})\s*=\s*(?:httpx\.(?:Async)?Client|aiohttp\.ClientSession|requests\.Session)\s*\(")
_FILE_NAMES = frozenset(_FILE_WORDS.split("|"))
_FROM_PY = re.compile(r"(?m)^[ \t]*from\s+(subprocess|os|shutil|requests|httpx|urllib\.request)\s+import\s+(\([^)]{0,600}\)|[^\n]{1,300})")
_FROM_KINDS = {"run": "command", "call": "command", "check_call": "command", "check_output": "command", "Popen": "command", "getoutput": "command", "system": "command", "popen": "command", "remove": "file", "unlink": "file", "rmtree": "file"}
_AXIOS = re.compile(r"\b(\w{1,40})\s{0,9}(?::\s{0,9}\w{1,60}\s{0,9})?=\s{0,9}(?:axios|got|ky|superagent)\.(?:create|extend|agent)\s{0,9}\(")
_RUN_NAMES = frozenset(("exec", "execSync"))

SAID = {"code": "request data is run as code", "command": "request data is part of a shell command: `; another command` in it runs too", "file": "a file is named by the request: `../` in the name leaves the folder",
        "address": "the server calls an address the request names: it can be one inside your own network"}
SEVERITY = {"code": "high", "command": "high", "file": "high", "address": "medium"}


@lru_cache(maxsize=64)
def _doors(text: str, js: bool) -> dict[str, re.Pattern | None]:
    """Under which further names this file runs commands, opens files and calls addresses."""
    names: dict[str, set[str]] = {"command": set(), "file": set(), "address": set()}
    direct: set[str] = set()
    if js:
        names["address"] |= {m.group(1) for m in _AXIOS.finditer(text)}
        names["command"] |= {m.group(1) for m in _PROMISED.finditer(text)}
        for m in _NAMED_JS.finditer(text):
            for part in m.group(1).split(","):
                name, _, other = re.sub(r"\s{1,20}as\s{1,20}|\s{0,20}:\s{0,20}", "\0", part.strip()).partition("\0")
                if name in (_RUN_NAMES if m.group(2) == "child_process" else _FILE_NAMES):
                    names["command" if m.group(2) == "child_process" else "file"].add(other or name)
    else:
        names["address"] |= {m.group(1) or m.group(2) for m in _CLIENT_PY.finditer(text)}
        for m in _FROM_PY.finditer(text):
            for part in m.group(2).strip("() \t").split(","):
                name, _, other = part.split("#")[0].strip().partition(" as ")
                if m.group(1) in ("requests", "httpx") and name in ("get", "post", "put", "head", "request"):
                    direct.add(other.strip() or name)
                elif name in _FROM_KINDS and not (name == "run" and m.group(1) != "subprocess"):
                    names[_FROM_KINDS[name]].add(other.strip() or name)
    out: dict[str, re.Pattern | None] = {}
    for kind, found in names.items():
        alts = "|".join(sorted(map(re.escape, found)))
        if kind == "address" and direct:
            called = "|".join(sorted(map(re.escape, direct)))
            alts = rf"(?<![\w$.])(?:{called})\s*\(" + (rf"|(?<![\w$])(?:(?:self|this)\.)?(?:{alts})\.(?:get|post|put|head|request|patch)\s*\(" if alts else "")
            out[kind] = re.compile(alts)
            continue
        out[kind] = None if not alts else re.compile(rf"(?<![\w$])(?:(?:self|this)\.)?(?:{alts})\.(?:get|post|put|head|request|patch)\s*\(" if kind == "address" else rf"(?<![\w$.])(?:{alts})\s*\(")
    return out


# --------------------------------------------------------------------------------------------- the value and what looks at it

_PART = re.compile(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*(?!\s*\()|\[\s*['\"][\w-]+['\"]\s*\]|\.get\(\s*['\"][\w-]+['\"]\s*\)|\.(?:query|param|header)\(\s*['\"][\w-]+['\"]\s*\))*")
_STRING = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")
_WORDS = frozenset(("await", "new", "String", "str", "return", "const", "let", "var", "if", "not", "and", "or", "in", "is", "None", "null", "undefined", "true", "false", "True", "False", "path", "Path", "os", "process", "URL", "encodeURIComponent",
                    "req", "request", "res", "ctx", "c", "event", "console", "Buffer", "JSON", "Number", "pathlib", "urllib", "typeof", "f", "r", "b", "fs", "self", "this"))
_KEEPS = re.compile(r"(?:await\s{1,9})?\(?\s{0,9}(?:new\s+URL|(?:urllib\.parse\.)?url(?:parse|split)|(?:os\.)?path\.(?:resolve|join|normalize|relative|abspath|realpath|normpath|relpath)|realpath(?:Sync)?|String|str|(?:pathlib\.)?Path|decodeURIComponent|unquote)\s{0,9}\(|(?:await\s{1,9})?\(?\s{0,9}[A-Za-z_][\w.]*\s*/\s*[(\w]"
                    r"|(?:await\s{1,9})?[\w$.\[\]'\"]{1,100}\.(?:trim|strip|toLowerCase|lower|toString|resolve|decode|normalize)\(")


def _parts(expr: str) -> list[str]:
    """The names an expression is made of: `base + req.query.name` gives base and req.query.name."""
    inner = " ".join(_interpolations(expr)) if "`" in expr or re.match(r"[fF][\"']", expr.strip()) else ""
    keep = {m.start(): m.group() for m in _PART.finditer(expr)}
    bare = _STRING.sub(lambda m: " " * len(m.group()), expr)
    out = [v for at, v in keep.items() if bare[at] != " "] + [m.group() for m in _PART.finditer(inner)]
    return list(dict.fromkeys(p for p in out if p not in _WORDS))[:20]


def _names(first: str, body: str, js: bool, back: bool = True) -> list[str]:
    """The value that is used, under every name it has in this function: what it was made from, and what was made from it to look at it."""
    names = dict.fromkeys(_parts(first))
    given = [(lhs.strip(), rhs) for lhs, rhs in assigns(body, js)[:300] if re.fullmatch(r"[\w$]+", lhs.strip())]
    for _ in range(4 if back else 0):
        size = len(names)
        for lhs, rhs in given:
            if lhs in names:
                names.update(dict.fromkeys(_parts(rhs)))
        if len(names) == size or len(names) > 40:
            break
    for _ in range(4):
        size = len(names)
        for lhs, rhs in given:
            if lhs not in names and _KEEPS.match(rhs.strip()[:400]) and any(p in names or p.split(".")[0] in names for p in _parts(rhs)):
                names[lhs] = None
        if len(names) == size or len(names) > 40:
            break
    return list(names)


def _near(first: str, body: str, js: bool, back: bool = True) -> re.Pattern | None:
    alts = "|".join(re.escape(n).replace(r"\?", r"\??") for n in sorted(_names(first, body, js, back), key=len, reverse=True))
    return re.compile(rf"(?<![\w$.])(?:{alts})(?![\w$])") if alts else None


_JOINS = re.compile(r"\bjoin\s*\(|\bresolve\s*\(|\$\{|^\s*[fF]['\"]|['\"]\s*\+|\+\s*['\"]|\w\s*/\s*[\w(]|\+\s*\w|\bconcat\(")


def _pieces(first: str, body: str, js: bool, taint) -> tuple[str, list[str]]:
    """(the name of a value that was put together, the pieces of it that come out of the request). Each piece needs its own look."""
    whole, expr = "", first
    for _ in range(4):
        m = re.fullmatch(r"\s*([\w$]+)\s*", expr)
        made = [rhs for lhs, rhs in assigns(body, js) if m and lhs.strip() == m.group(1) and _JOINS.search(rhs)]
        if not made:
            break
        whole, expr = whole or m.group(1), " + ".join(made[-3:])
    return whole, [p for p in _parts(_CASTS.sub("0", expr)) if taint.touches(p)] if _JOINS.search(expr) else []


_LOGGED = re.compile(r"\b(?:console|logger|logging|log|winston|pino)\.\w{1,12}\([^\n]{0,600}")  # written down, not looked at
_JUDGED = (r"(?:\s*(?:\|\|[^\n=!]{0,20}|\?\?[^\n=!]{0,20}|\??\.(?:toLowerCase|lower|strip|trim|split|replace|rstrip|rsplit)\([^()\n]{0,40}\)(?:\[-?\d\])?|\)))*\s*(?:[!=]==?|(?:not\s+)?in\b|\??\.(?:endsWith|startsWith|endswith|startswith|match|includes)\()")
_LOOKS = r"\b\w*(?:has|includes|indexOf|test|some|every|lookup|resolve|isIP|getaddrinfo|gethostby|ip_address|match|search|[pP]rivate|[aA]llow|[bB]lock|[vV]alid|[cC]heck|[sS]afe|[pP]ublic|[iI]nternal|[pP]ermit|[tT]rust|[vV]erif|[aA]ssert|[eE]nsure)\w*\([^()\n]{0,80}"


@lru_cache(maxsize=1024)
def _host_judged(n: str, body: str) -> bool:
    """Whether the host of an address is compared with something: showing it as the title of a page is no check."""
    said = rf"(?:{n}|\b(?:new\s+URL|url(?:parse|split))\(\s*(?:String\()?{n}\s*(?:,[^()\n]{{0,80}})?\)+)\??\.(?:hostname|host|origin|netloc)\b"
    names = [said, *(rf"(?<![\w$.]){re.escape(m.group(1))}(?![\w$])" for m in itertools.islice(re.finditer(rf"(?<![\w$])([\w$]{{1,60}})\s*=\s*(?:\(\s*)?(?:{said})", body), 10))]
    for m in itertools.islice(re.finditer(rf"\{{([^{{}}\n]{{0,200}})\}}\s*=\s*(?:new\s+URL\(\s*(?:String\()?)?{n}", body), 10):
        names += [rf"(?<![\w$.]){re.escape((other or key).strip())}(?![\w$])" for key, _, other in (p.partition(":") for p in m.group(1).split(",")) if key.strip() in ("hostname", "host", "origin")]
    alts = "|".join(names)
    return bool(re.search(rf"(?:{alts}){_JUDGED}|[!=]==?\s*(?:{alts})|{_LOOKS}(?:{alts})", body))


_LOOPS = re.compile(r"\bfor\s{1,20}[\w,()][\w ,()]{0,120}? in\b")
_ANCHORED = re.compile(r"/\^[^/\n]*|['\"]\^|\\A|fullmatch")


def _regex_holds(said: str, whole: str, kind: str) -> bool:
    """Whether a pattern lets only some values through: /^[\\w-]+$/ does, /\\S/ and /^https?:/ do not."""
    m = re.fullmatch(r"\s*([A-Za-z_$][\w$.]*)\s*", said)
    if m:
        name = re.escape(m.group(1).split(".")[-1])
        d = re.search(rf"(?<![\w$.]){name}\s*(?::[^=\n]{{1,60}})?=\s*(?:re\.compile\(\s*)?([^\n]{{1,300}})", whole)
        if not d:
            return True  # kept elsewhere: it has a name, so somebody thought about it
        said = d.group(1)
    if kind == "address":
        return bool(re.search(r":(?:\\?/){2}[^\s'\"/]*\w{2}|\^[^:\n]{0,40}\w+\\\.\w+", said)) and not re.search(r"^\W*\^https\??:\\?/\\?/\W*(?:\.\*|\.\+|/|$)", said)
    if not re.search(r"\$['\"/]|\\[zZ]['\"]|fullmatch", said) or kind == "file" and re.search(r"\[(?=[^\]\n]{0,200}\.)(?=[^\]\n]{0,200}/)[^\]\n]{1,200}\]", said):
        return False
    return bool(_ANCHORED.search(said)) and not re.search(r"\.[*+]\$?['\"/]", said)


_JUDGES = re.compile(r"(?<!in)valid|invalid(?!at)|safe|check(?!out|_output|_call|point)|assert|allow|inside|within|permit|ensure(?!_?dir)|saniti|clean(?!_?up)|public|private|internal|ssrf|verif|guard|block|escape|quote", re.I)
_CALLS = re.compile(r"(?<![\w$])(\.?(?:[\w$]{1,60}\.){0,3}[\w$]{1,80})\s*\(")


def checked(kind: str, first: str, body: str, whole: str, js: bool, helpers: Helpers | None = None, taint=None) -> bool:
    """Whether the function looks at this very value before it uses it. Of a path or a command that was put together out of several values
    of the request, it has to look at each of them or at the whole."""
    if taint is not None and kind in ("file", "command"):
        made, pieces = _pieces(first, body, js, taint)
        if len(pieces) > 1 or pieces and taint.lang == "py":  # `columns: int` says nothing about the title beside it
            return made and _looked_at(kind, made, body, whole, js, helpers, False) or all(_looked_at(kind, p, body, whole, js, helpers) for p in pieces)
    return _looked_at(kind, first, body, whole, js, helpers)


# { filename: path.basename(file) }, res.download(file, path.basename(file)): what the visitor's copy will be called, not which file is read
_SHOWN = re.compile(r"\b(?:file_?[nN]ame|name|title|label|download_?[nN]ame|attachment_filename)\s?[:=]\s?(?:os\.)?(?:path\.)?basename\([^()\n]{1,80}\)(?=\s?[,})\n])|\$?\{\s?(?:os\.)?(?:path\.)?basename\([^()\n]{1,80}\)\s?\}|\b(?:download|attachment)\([^()\n]{0,80}(?<![\w$.])(?:os\.)?(?:path\.)?basename\([^()\n]{1,80}\)")


def _looked_at(kind: str, first: str, body: str, whole: str, js: bool, helpers: Helpers | None, back: bool = True) -> bool:
    near = _near(first, body, js, back)
    if near is None:
        return False
    n = near.pattern
    body = _LOGGED.sub("", _LOOPS.sub("for", body))
    if kind == "file" and "name" in body:
        body = _SHOWN.sub(" ", body)
    if kind == "command":
        if re.search(rf"(?:quote|shellescape|escapeShellArg|shlex\.join)\s*\([^()\n]{{0,80}}{n}", body, re.I):
            return True
    elif kind == "file":
        if re.search(rf"{n}(?:\.\w{{1,30}}\(\))?\.(?:startsWith|startswith|is_relative_to|relative_to)\(\s*(?!['\"`](?:[./~\\]{{1,2}}|https?:?/{{0,2}}|data:)['\"`])|{n}\.includes\(\s*['\"](?:\.\.|/|\\\\)|['\"](?:\.\.[/\\]*|/|\\\\)['\"]\s+(?:not\s+)?in\s+{n}"
                     rf"|\b(?:commonpath|commonprefix|relative|relpath)\([^\n]{{0,120}}{n}|\b(?:basename|secure_filename|safe_join|slugify|sanitize\w{{0,20}}|filenamify)\([^()\n]{{0,80}}{n}|\bPath\(\s*{n}\s*\)\.name\b"
                     rf"|{n}(?:\.\w{{1,30}}\(\))?\.replace(?:All)?\(\s*/\[\^|\bre\.sub\([^\n]{{0,80}}\[\^[^\n]{{0,80}}{n}", body):
            return True
    elif kind == "address":
        if _host_judged(n, body) or re.search(r"ssrfFilter|request-filtering-agent|useAgent\(|[sS]mokescreen", body) \
                or re.search(rf"{n}\.(?:startsWith|startswith)\(\s*(?:\(\s*)?(?:['\"`]https?://\w|[A-Za-z_$])", body):
            return True
    if re.search(rf"(?<![\w$])[\w$.]{{1,80}}(?<!params)(?<!query)(?<!body)\.(?:includes|has|indexOf|hasOwn|hasOwnProperty)\(\s*(?:[\w$]{{1,40}}\s*,\s*)?(?:String\()?{n}\s*\)|{n}\s+(?:not\s+)?in\s+[\w$]|\bswitch\s*\(\s*{n}\s*\)", body):
        return True
    for m in itertools.islice(re.finditer(rf"(/(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*|[\w$.]{{1,60}})\.test\(\s*(?:String\()?{n}|{n}\.match\(\s*([^\n)]{{1,200}})|\bre\.((?:full)?match\(\s*[^\n,]{{1,200}}),\s*{n}|(?<![\w.])([A-Z_]\w{{1,60}})\.(?:full)?match\(\s*{n}", body), 20):
        if _regex_holds(next(g for g in m.groups() if g), whole, kind):
            return True
    for m in itertools.islice(_CALLS.finditer(body), 200):
        name = m.group(1).split(".")[-1]
        known = helpers.by_name(m.group(1), whole) if helpers else []
        if not known and (not _JUDGES.search(name) or re.search(r"(?i)revalidat|ensure_?(?:file|folder|parent|exists|link)|blockblob|quota", name)) or not near.search(_call_args(body, m.end() - 1, not js)[:400]):
            continue
        if not known or any(kind in helpers.summary(k).checks for k in known[:3]):
            return True
    return _by_schema(first, body, whole, near) or js and helpers is not None and _by_description(first, body, whole, helpers)


def _by_description(first: str, body: str, whole: str, helpers: Helpers) -> bool:
    """The same for a description that stands before the handler or in another file."""
    from .schemas import restricted

    pieces = " ".join(_interpolations(first)) if first.strip()[:1] == "`" else first
    fields = {}
    for p in _parts(pieces):
        fields[re.split(r"[.\[]", p.replace("?", ""))[-1].strip("'\"] ")] = p
    if not fields or len(fields) > 4 or not all(re.fullmatch(r"[\w$]{1,60}", f) for f in fields):
        return False
    for f, p in fields.items():  # const folder = input.name: only called like the field
        if f == p and any(not re.match(rf"[\w$.?!]{{0,80}}\.{re.escape(f)}\s?(?:[;,)\n]|$)", m.group(1)) for m in itertools.islice(re.finditer(rf"(?<![\w$.]){re.escape(f)}\s?=(?![=>])\s?([^;\n]{{0,200}})", body), 10)):
            return False
    return all(restricted(f, body, whole, helpers.project) for f in fields)


_SHAPES = r"(?:z|v|yup|joi|Joi)\.[^,\n}]{0,120}(?:regex|enum|uuid|number|int|cuid2?|ulid|literal|nativeEnum|picklist|slug|matches|valid)\s*\("


def _by_schema(first: str, body: str, whole: str, near: re.Pattern) -> bool:
    """The field was described before it came here: name: z.string().regex(…), name: Literal["a", "b"]."""
    fields = {re.split(r"[.\[]", p)[-1].strip("'\"] ") for p in _parts(first)} | {p.replace("\\", "") for p in re.findall(r"[\w$]+", near.pattern) if len(p) > 2}
    for m in (m for f in fields if f for m in _described(f, whole)):
        shape = re.search(r"(\w{1,80})$", _owner(whole, m))
        if not shape or re.search(rf"\b{shape.group(1)}\b", body) or re.search(rf"(?<!typeof )(?<!const )(?<!class )(?<!let )(?<!var )\b{shape.group(1)}\b(?!\s*\.\s*(?:safe)?[pP]arse|\s*=)", whole):
            return True  # described, and used on what came in: a list of colours elsewhere in the file has a name too
    return False


def _owner(whole: str, at: int) -> str:
    """The line that names the schema a field stands in: `const Body = z.object({`, `class Body(BaseModel):`."""
    found = None
    for m in _BEGINS_A_SHAPE.finditer(whole, max(0, at - 6000), at):
        found = m
    return found.group(1) if found else ""


_BEGINS_A_SHAPE = re.compile(r"(?m)^(?:export[ \t]+)?((?:(?:const|let|var|class)[ \t]+)?\w{1,80}\b)(?=[ \t]*(?::[^=\n]{1,80})?=[ \t]*\w|[ \t]*\([^\n]{0,200}\)[ \t]*:|[ \t]*:[ \t]*$)")


@lru_cache(maxsize=2048)
def _described(f: str, whole: str) -> tuple[int, ...]:
    return tuple(m.start() for m in itertools.islice(re.finditer(rf"(?<![\w$])['\"]?{re.escape(f)}['\"]?\s*:\s*(?:{_SHAPES}|(?:Annotated\[[^\n]{{0,80}})?(?:Literal\[|constr\([^\n]{{0,80}}(?:regex|pattern)|[^\n]{{0,60}}\bField\([^\n]{{0,120}}(?:pattern|regex)\s*=|(?:uuid\.)?UUID\b|int\b))", whole), 10))


# --------------------------------------------------------------------------------------------- where it ends

def ends(text: str, start: int, end: int, js: bool, taint, helpers: Helpers | None = None, depth: int = 0, taints: dict | None = None) -> list[tuple[str, int, str, str]]:
    """(kind, position, by what function, the value) for every place in text[start:end] where a tainted value becomes a command, a file or an address."""
    body = text[start:end]
    doors = _doors(text, js)
    out: list[tuple[str, int, str, str]] = []
    by_kind = taints or {}

    def look(kind: str, m: re.Match, at: int) -> str:
        args = _call_args(text, start + at - 1, not js)
        return _CASTS.sub("0", (_top_level("(" + args + ")") or [""])[0].strip())  # a number names no file and no command

    runs = [*itertools.islice((_RUN_JS if js else _RUN_PY).finditer(body), 50), *(itertools.islice(doors["command"].finditer(body), 50) if doors["command"] else ())]
    for m in runs:
        name = next((g for g in m.groups() if g), "") if m.re.groups else ""
        if not name:  # a name of its own: run = promisify(exec), from subprocess import run
            said = m.group().rstrip("( \t\n")
            name = said if not js and said in _LISTS else "exec"
        args = _call_args(text, start + m.end() - 1, not js)
        first = look("command", m, m.end())
        if js and name not in ("eval", "Function") and not re.search(r"child_process|\bexeca\b|shelljs", text):
            continue
        through = re.match(r"\s*(?:\[\s*)?['\"](?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)['\"]\s*,\s*(?:\[\s*)?['\"](?:-l?i?c|-lc|/c|/C|-Command)['\"]\s*,([\s\S]*)", args)
        shell = name not in _LISTS or bool(re.search(r"\bshell\s*[:=]\s*(?:true|True)\b", args))
        code = name in ("eval", "Function") or name == "exec" and not js
        if through:  # spawn('sh', ['-c', `convert ${file}`])
            shell, first = True, _CASTS.sub("0", (_split_args(through.group(1)) or [""])[0].strip().rstrip("]"))
        elif name == "Function":
            first = (_split_args(args) or [""])[-1].strip()
        elif shell and name in _LISTS and js and "[" in args:  # spawn('convert', [name], { shell: true })
            first = _CASTS.sub("0", args[:args.rfind("{")] if "{" in args else args)
        t = by_kind.get("command", taint)
        if shell and not (first.startswith("[") and js) and t.touches(first) and not _CAST.match(first) and not checked("command", first, body, text, js, helpers, t):
            out.append(("code" if code else "command", m.start(), "", first))
            break
    for kind, pattern in (("file", _FILE_JS if js else _FILE_PY), ("address", _CALL_JS if js else _CALL_PY)):
        t = by_kind.get(kind, taint)
        for m in [*itertools.islice(pattern.finditer(body), 50), *(itertools.islice(doors[kind].finditer(body), 50) if doors[kind] else ()),
                  *(itertools.islice(_BY_PATH.finditer(body), 50) if kind == "file" and not js else ())]:
            args = _call_args(text, start + m.end() - 1, not js)
            first = look(kind, m, m.end())
            if m.re is _BY_PATH:
                first, args = _before(body, m.start()), ""
                made = [rhs for lhs, rhs in assigns(body, False) if lhs.strip() == first.strip()]
                if not re.search(r"\bPath\b|\s/\s|\bpath\b", " ".join([first, *made])):
                    continue
            elif kind == "file" and re.search(r"copy|\bcp|rename|move|replace", m.group()) and len(both := _split_args(args)) > 1 and not (t.touches(first) and not _OWN_UPLOAD.search(_SENT_NAME.sub("sent", first))):
                first = _CASTS.sub("0", both[1].strip())
            if kind == "file":
                if not t.touches(first) or _CAST.match(first) or re.search(r"\broot\s*:", args) or _OWN_UPLOAD.search(_SENT_NAME.sub("sent", first)):
                    continue
            else:
                where = re.match(r"\{\s{0,99}(?:[^{}]{0,200}?,\s{0,20})?(?:url\s*:\s*([^,}]{1,200})|(url)\s*[,}])", first)
                first = (where.group(1) or where.group(2)).strip() if where else first
                begin = re.sub(r"^[fF]?[`'\"]\s*(?:https?://)?\$?\{?|^(?:new\s+URL|String|str)\(|^(?:json\.loads|JSON\.parse)\((?=[^()\n]{1,80}\)\s*[\[.])", "", first)
                named = re.match(r"[\w$.?]+(?:\[['\"][\w-]+['\"]\]|\.get\(['\"][\w-]+['\"]\)|\(\s*['\"][\w-]+['\"]\s*\))?", begin)
                if not named or first[:1] in "'\"" and not first.startswith(("'https://' +", '"https://" +')) or not t.touches(named.group()) or re.search(r"\bprocess\.env|\bos\.environ|\bsettings\.", named.group()):
                    continue
                if re.match(r"`|[fF][\"'`]", first) and not re.match(r"[fF]?[`'\"]\s*(?:https?://)?\$?\{", first):
                    continue
                if not re.fullmatch(r"\s*[\w$.?]+\s*", first):
                    first = named.group()  # what decides where a call goes is its first part
            if kind == "address" and _host_is_fixed(first, body, js, t):
                continue
            if not checked(kind, first, body, text, js, helpers, t):
                out.append((kind, m.start(), "", first))
                break
    if helpers and depth < 3:
        have = {k for k, *_ in out}
        for m in itertools.islice(_CALLS.finditer(body), 300):
            name = m.group(1).split(".")[-1]
            for known in helpers.by_name(m.group(1), text)[:3]:
                if known.start <= start + m.start() < known.end and known.src.text is text:
                    continue  # the function itself
                s = helpers.summary(known, depth + 1)
                if not s.ends:
                    continue
                args = _split_args(_call_args(text, start + m.end() - 1, not js))
                for i, kind, line, keys in s.ends:
                    if kind in have:
                        continue
                    arg = next((a.split("=", 1)[1] for a in args if re.match(rf"\s*{re.escape(known.params[i][0])}\s*=(?!=)", a)), None) if not js else None
                    arg = arg if arg is not None else args[known.params[i][1]] if known.params[i][1] < len(args) else ""
                    if js and arg.strip().startswith("{") and (wanted := {known.params[i][2]} if known.params[i][2] else keys):
                        arg = " + ".join(_entries(arg.strip(), wanted))
                    t = by_kind.get("command" if kind == "code" else kind, taint)
                    arg = _CASTS.sub("0", arg)
                    if kind == "address" and _host_is_fixed(arg.strip(), body, js, t):
                        continue  # fetchSoon(`https://dns.example/resolve?name=${domain}`)
                    if arg.strip() and t.flows(arg) and not _CAST.match(arg.strip()) and not checked("command" if kind == "code" else kind, arg.strip(), body, text, js, helpers, t):
                        have.add(kind)
                        out.append((kind, m.start(), f"{name}() in {known.src.rel}, line {line}", arg.strip()))
    return out


_HOST_FIRST = re.compile(r"[fF]?[`'\"]\s*(?:/(?![/\\])|https?://[\w.-]{3,}[/?`'\"]|['\"`]$)")
_NAME_FIRST = re.compile(r"[fF]?[`'\"]\$?\{\s*([\w$.?]{2,100})\s*\}|([A-Z][A-Z0-9_]{2,60})\s*\+")


def _host_is_fixed(expr: str, body: str, js: bool, taint, depth: int = 0) -> bool:
    """Whether the program itself writes down where a call goes and the request only fills in what follows: `${CHECKER_URL}/${region}`, each
    of a list of `https://icons.example/${host}`."""
    e = expr.strip().rstrip(";,").strip()
    if _HOST_FIRST.match(e) or e in ("''", '""', "``"):
        return True
    if m := _NAME_FIRST.match(e):
        name = m.group(1) or m.group(2)
        return bool(re.search(r"(?i)url|host|base|endpoint|origin|api", name)) and not taint.touches(name) and not name.startswith(("this.", "self."))
    if depth > 2:
        return False
    if e.startswith("[") and e.endswith("]"):
        parts = [p for p in _split_args(e[1:-1]) if p.strip()]
        return bool(parts) and all(_host_is_fixed(p, body, js, taint, depth + 1) for p in parts)
    if not re.fullmatch(r"[A-Za-z_$][\w$]{0,60}", e):
        return False
    if over := re.search(rf"\bfor\s*\(\s*(?:const|let)\s+{re.escape(e)}\s+of\s+([\w$]{{1,60}})\s*\)|\bfor\s+{re.escape(e)}\s+in\s+(\w{{1,60}})\s*:", body):
        return _host_is_fixed(over.group(1) or over.group(2), body, js, taint, depth + 1)
    given = [rhs for lhs, rhs in assigns(body, js) if lhs.strip() == e]
    return bool(given) and all(_host_is_fixed(g, body, js, taint, depth + 1) for g in given)


_LISTS = frozenset(("spawn", "spawnSync", "execFile", "execFileSync", "execa", "execaSync", "run", "call", "check_call", "check_output", "Popen", "create_subprocess_exec"))  # take a program and its arguments, no shell


def _before(body: str, dot: int) -> str:
    """The value a method is called on: `(ROOT / name)` before `.read_text()`."""
    if body[dot - 1:dot] != ")":
        return re.search(r"(?<![\w.])[\w.]*$", body[max(0, dot - 100):dot]).group()
    depth, i = 0, dot - 1
    while i > max(0, dot - 600):
        depth += (body[i] == ")") - (body[i] == "(")
        if not depth:
            break
        i -= 1
    name = re.search(r"(?<![\w.])[\w.]*$", body[max(0, i - 100):i]).group()
    return name + body[i:dot] if name else body[i + 1:dot - 1]


_SENT_NAME = re.compile(r"\b(?:os\.path|(?:req|request|ctx|c|ctx\.request|c\.req)\.(?:query|body|params|args|form|json|values|GET|POST|data)|(?:body|payload|data|input|query|params|dto|props)(?=\.))(?:\??\.[\w$]+(?!\s*\())?")
_OWN_UPLOAD = re.compile(r"\.(?:file|stream|buffer|path)\b|\.files?\b")


def _entries(literal: str, keys) -> list[str]:
    """What `{ name: req.query.name, limit }` holds under these keys, and anything spread into it."""
    out = []
    for part in _top_level(literal[:_close(literal, 0)]):
        key, _, value = part.partition(":")
        if part.startswith("..."):
            out.append(part[3:])
        elif key.strip("'\" ") in keys:
            out.append(value.strip() or key.strip())
    return out


# --------------------------------------------------------------------------------------------- the functions of the app

@dataclass
class Function:
    name: str
    src: object
    start: int
    end: int
    method: bool  # called on something: `store.load(id)`
    params: list[tuple[str, int, str]]  # the names, which argument each belongs to and, for one taken out of an object, its key there
    keeps: bool = False  # a class: what its constructor is given is kept in this.name
    numbers: tuple = ()  # the ones that are numbers: they name no file and no command, but a record or an amount


@dataclass
class Summary:
    ends: list[tuple[int, str, int, frozenset]] = field(default_factory=list)  # (parameter, kind, line, the keys of it that get there)
    gives_back: bool = True  # what it returns is made of what it was given
    checks: set[str] = field(default_factory=set)  # it looks at the value as somebody does who opens a file or calls an address


_NO_TEXT = re.compile(r":\s*(?:Optional\[\s*)?(?:int|float|bool|UUID|uuid\.UUID|date|datetime)\b")
_RETURNS = re.compile(r"\breturn\b\s*([^;\n]{1,400})")


@lru_cache(maxsize=4096)
def _names_file(stem: str, text: str) -> bool:
    stem = re.escape(stem)
    return bool(re.search(rf"['\"./ ]{stem}(?:\.\w{{1,5}})?['\"]|\b(?:from|import)\s[^\n]{{0,200}}\b{stem}\b", text))


_GIVES_OUT = re.compile(r"\bexport\s+default\s+(?:async\s+)?(?:function\s+)?(?!async\b|function\b|class\b|new\b)([A-Za-z_$][\w$]{0,80})|\bmodule\.exports\s*=\s*(?:async\s+)?(?:function\s+)?(?!async\b|function\b|class\b|new\b)([A-Za-z_$][\w$]{0,80})\s*(?=[;\n(]|$)")
_IMPORTS = re.compile(r"\bimport\s{1,9}(?:([\w$]{1,80})\s{0,9},?\s{0,9})?(?:\{([^{}]{0,600})\}\s{0,9})?from\s{0,9}['\"]([^'\"\n]{1,200})['\"]|(?:const|let|var)\s{1,9}(?:([\w$]{1,80})|\{([^{}]{0,600})\})\s{0,9}=\s{0,9}(?:await\s{1,9}import|require)\(\s{0,9}['\"]([^'\"\n]{1,200})['\"]")
_IMPORTS_PY = re.compile(r"(?m)^[ \t]*from\s{1,9}([\w.]{1,200})\s{1,9}import\s{1,9}(\([^()]{0,1000}\)|[^\n]{1,400})")


def _stem(rel: str) -> str:
    """helpers for lib/helpers.ts and for lib/helpers/index.ts."""
    head, name = posixpath.split(re.sub(r"\.(?:d\.)?[cm]?[jt]sx?$|\.py$|\.(?:vue|svelte)$", "", rel))
    return posixpath.basename(head) if name in ("index", "__init__") and head else name


_CLASS_JS = re.compile(r"(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]{0,80})(?:\s*<[^{\n]{0,200}?>)?(?:\s+extends\s+([\w$.]{1,80}))?")
_CLASS_PY = re.compile(r"(?m)^[ \t]*class[ \t]+([A-Za-z_]\w{0,80})[ \t]*(?:\([ \t]*([\w.]{1,80}))?")


def _kind_of(on: str, text: str) -> str:
    """The class that a file says a name is of: `private readonly charts: ChartsRepository`, `results = LabResults(db)`, `new Shelf(…)`."""
    n = re.escape(on)
    m = re.search(rf"(?<![\w$]){n}\s{{0,9}}[?!]?\s{{0,9}}(?::\s{{0,9}}([\w$.]{{1,80}})\s{{0,9}})?=(?![=>])\s{{0,9}}(?:await\s{{1,9}})?(?:new\s{{1,9}})?([A-Z][\w$]{{0,80}})\s{{0,9}}[(<]", text) \
        or re.search(rf"(?<![\w$]){n}\s{{0,9}}[?!]?\s{{0,9}}:\s{{0,9}}(?:Annotated\[\s{{0,9}})?()([A-Z][\w$]{{0,80}})", text)
    return m.group(2) if m else ""


@lru_cache(maxsize=512)
def _imported(text: str) -> dict[str, tuple[str, str]]:
    """The names a file gives to what it imports: {name here: (name there, or default; the file)}."""
    out: dict[str, tuple[str, str]] = {}
    for m in itertools.islice(_IMPORTS.finditer(text), 300):
        spec = m.group(3) or m.group(6)
        if spec[:1] not in ".@~#/" and "/" not in spec:
            continue
        for part in (m.group(2) or m.group(5) or "").split(","):
            there, _, here = re.sub(r"\s{1,20}as\s{1,20}|\s{0,20}:\s{0,20}", "\0", part.strip().removeprefix("type ")).partition("\0")
            if there:
                out[here or there] = (there, _stem(spec))
        if whole := m.group(1) or m.group(4):
            out[whole] = ("default", _stem(spec))
    for m in itertools.islice(_IMPORTS_PY.finditer(text), 300):
        for part in m.group(2).strip("() \t").split(","):
            there, as_, here = part.split("#")[0].strip().partition(" as ")
            if as_:
                out[here.strip()] = (there.strip(), m.group(1).split(".")[-1])
    return out


@lru_cache(maxsize=64)
def _own_state(text: str) -> str:
    """The file with `this.file` read as `file`, every sign still in its place."""
    return re.sub(r"\bthis\.#?(?=[A-Za-z_$])", lambda m: " " * len(m.group()), text)


_TYPED_NUMBER = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,9}\??\s{0,9}:\s{0,9}(?:number|boolean|bigint)\b(?!\s{0,9}(?:\[|\|\s{0,9}(?!undefined|null)))")


def _js_params(given: str) -> list[tuple[str, int, str]]:
    params = []
    for i, p in enumerate(_split_args(given)):
        p = re.sub(r"^\s*(?:@\w+\([^()\n]{0,80}\)\s*)?(?:(?:private|public|protected|readonly)\s+){0,3}", "", p.strip())
        inner = re.match(r"\{([^{}]{0,400})\}", p)
        for q in inner.group(1).split(",") if inner else ():
            key, _, other = q.split("=")[0].partition(":")
            params.append((other.strip() or key.strip(" .\n\t"), i, key.strip(" .\n\t")))
        if not inner:
            params.append((re.split(r"[:=?]", p)[0].strip(" .\n\t"), i, ""))
    return params


_COMMON = frozenset("get set has add find delete remove update create destroy load save read push pop fetch show edit patch join resolve parse stringify map filter forEach reduce replace split slice includes test exec send write log run query append next keys values entries "
                    "toString format trim concat close open start stop emit on once use call apply bind match search sort then catch post put head request render end json text list count first last all clear init build encode decode check copy move".split())
_BUILT_IN = frozenset("searchparams params headers cookies formdata req request res response url json path fs object array math string number date promise console process map set buffer window document localstorage sessionstorage os re logging logger".split())


class Helpers:
    def __init__(self, project) -> None:
        self.all: dict[str, list[Function]] = {}
        self.done: dict[int, Summary] = {}
        self.depth: dict[int, int] = {}
        self.default: dict[str, str] = {}
        self.classes: dict[str, str] = {}
        self.parents: dict[str, str] | None = None
        self.lines: dict[tuple[str, int, int], list[str]] = {}
        self.class_starts: dict[str, list[tuple[int, str]]] = {}
        self.deep = 0  # functions being read at this moment, one inside the other
        self.project = project
        for s in project.srcs.values():
            if s.test or s.client or s.lang not in ("js", "py") or len(s.text) > 600_000:
                continue
            found = 0
            if s.lang == "js":
                self._names_of(s)
                for name, method, start, end, given in js_functions(s.text):
                    if name in NOT_HELPER and name != "default" and not method:
                        continue
                    known, counts = _js_params(given), _TYPED_NUMBER.findall(given)
                    self._keep(name, s, start, end, [p for p in known if p[0] not in counts], method, numbers=[p for p in known if p[0] in counts])
                for m in itertools.islice(_JS_CLASS.finditer(s.text), 100):  # new Job(file).run(): what the constructor is given is this.file everywhere
                    end = _close(s.text, m.end() - 1)
                    made = re.compile(r"\bconstructor\s*(?=\()").search(s.text, m.end(), end)
                    if made and "this." in s.text[made.end():end]:
                        self._keep(m.group(1), s, made.end(), end, _js_params(_call_args(s.text, made.end())), False, True)
            else:
                for m in PY_DEF.finditer(s.text):
                    if found > 1500 or m.group(2) in NOT_HELPER:
                        continue
                    start, end, given = _py_def_span(s.text, m)
                    names = [p.strip() for p in _split_args(given)]
                    method = names[:1] in (["self"], ["cls"])
                    names = [p for p in names[method:] if p not in ("*", "/")]
                    given = [(re.split(r"[:=]", p)[0].strip(" *"), i, "", bool(_NO_TEXT.search(p))) for i, p in enumerate(names)]
                    self._keep(m.group(2), s, start, end, [p[:3] for p in given if not p[3]], method, numbers=[p[:3] for p in given if p[3]])
                    found += 1

    def _keep(self, name: str, src, start: int, end: int, params: list[tuple[str, int, str]], method: bool, keeps: bool = False, numbers=()) -> None:
        params = [p for p in params if re.fullmatch(r"[A-Za-z_$][\w$]*", p[0])][:12]
        if params or numbers:
            self.all.setdefault(name, []).append(Function(name, src, start, end, method, params, keeps, tuple(numbers[:12])))

    def _names_of(self, s) -> None:
        """export default function convert, module.exports = convert: what a file gives whoever imports it under a name of their own."""
        if m := _GIVES_OUT.search(s.text):
            self.default[_stem(s.rel)] = m.group(1) or m.group(2)

    def by_name(self, said: str, text: str) -> list[Function]:
        """The functions a name stands for in a file with this text: its own, or those of the files it imports."""
        name = said.split(".")[-1]
        if "." not in said and (there := _imported(text).get(name)):  # import { convert as toFormat } from './convert'
            real, stem = there
            named = self.default.get(stem, "default") if real == "default" else real
            hit = [f for f in self.all.get(named, ()) if not f.method and _stem(f.src.rel) == stem]
            if hit:
                return hit[:3]
        found = [f for f in self.all.get(name, ()) if not f.method or "." in said]
        if found and "." in said and any(f.method for f in found):
            for one in self._line_of(said.split(".")[-2], text):  # charts: ChartsRepository, which extends CrudRepository, where fetch() is
                if hit := [f for f in found if self._class_at(f) == one]:
                    return hit[:3]
        if found and "." in said and name in _COMMON:  # searchParams.get(name) is no function of the app, though one of them is called get
            on = re.sub(r"[^a-z0-9]", "", said.split(".")[-2].lower())
            if on in _BUILT_IN:
                return []
            found = [f for f in found if f.src.text is text or _names_file(posixpath.splitext(posixpath.basename(f.src.rel))[0], text) or len(on) > 2 and on in re.sub(r"[^a-z0-9]", "", f.src.rel.lower())]
        if len(found) > 1:
            found = [f for f in found if f.src.text is text] or [f for f in found if _names_file(posixpath.splitext(posixpath.basename(f.src.rel))[0], text)] or found
        return found if len(found) <= 3 else []  # a name that a dozen files use says nothing

    def _parents(self) -> dict[str, str]:
        """Every class of the app and the one it is built on."""
        if self.parents is None:
            self.parents = {}
            for s in self.project.srcs.values():
                if s.lang in ("js", "py") and not s.test and "class " in s.text:
                    for m in itertools.islice((_CLASS_JS if s.lang == "js" else _CLASS_PY).finditer(s.text), 200):
                        self.parents.setdefault(m.group(1), (m.group(2) or "").split(".")[-1])
        return self.parents

    def _class_at(self, f: Function) -> str:
        """The class a method stands in."""
        if f.src.rel not in self.class_starts:
            self.class_starts[f.src.rel] = [(m.start(), m.group(1)) for m in itertools.islice((_CLASS_JS if f.src.lang == "js" else _CLASS_PY).finditer(f.src.text), 200)]
        known = self.class_starts[f.src.rel]
        i = bisect_left(known, (f.start, ""))
        return known[i - 1][1] if i else ""

    def _line_of(self, on: str, text: str) -> list[str]:
        """The class of what a name holds in a file with this text, and those it is built on."""
        key = (on, hash(text), len(text))
        if key not in self.lines:
            known = self._parents()
            one = _kind_of(on, text)
            if not one and (there := _imported(text).get(on)):  # export const prescriptions = new Shelf(prisma.prescription)
                one = next((k for s in self.project.srcs.values() if s.lang in ("js", "py") and _stem(s.rel) == there[1] and (k := _kind_of(on if there[0] == "default" else there[0], s.text))), "")
            line: list[str] = []
            while one in known and one not in line and len(line) < 6:
                line.append(one)
                one = known[one]
            self.lines[key] = line
        return self.lines[key]

    def summary(self, f: Function, depth: int = 1) -> Summary:
        known = self.done.get(id(f))
        if known is not None and self.depth.get(id(f), 9) <= depth:
            return known
        if self.deep > 8:
            return known or Summary()
        self.deep += 1
        try:
            return self._summary(f, depth)
        finally:
            self.deep -= 1

    def _summary(self, f: Function, depth: int) -> Summary:
        self.depth[id(f)] = depth
        self.done[id(f)] = out = Summary()
        text, js = _own_state(f.src.text) if f.keeps else f.src.text, f.src.lang == "js"
        body = text[f.start:f.end]
        if len(body) > 60_000:
            return out
        taint = (_js_taint if js else _py_taint)(body, tuple(p[0] for p in f.params))
        reached = ends(text, f.start, f.end, js, taint, self, depth)
        for i, (p, _, _) in enumerate(f.params if reached else ()):
            one = (_js_taint if js else _py_taint)(body, (p,)) if len(f.params) > 1 else taint
            for kind, at, _, value in ends(text, f.start, f.end, js, one, self, depth) if len(f.params) > 1 else reached:
                used = [n for n in _names(value, body, js) if n == p or n.startswith((p + ".", p + "?."))]
                keys = frozenset() if p in used else frozenset(n.replace("?", "").split(".")[1] for n in used)
                if js and not keys and value.strip() != p:  # const { client, returnTo } = options, and the call goes to client.url
                    keys = _taken_out(p, value, body)
                out.ends.append((i, kind, f.src.line(f.start + at), keys))
        given = [m.group(1) for m in _RETURNS.finditer(body)]
        if js and not given and not body.startswith("{"):
            given = [body.split("=>", 1)[-1][:400]]
        out.gives_back = any(taint.flows(g) for g in given)
        for kind in ("file", "address"):
            if any(checked(kind, p, body, text, js, self) for p, _, _ in f.params):
                out.checks.add(kind)
        return out


def _taken_out(name: str, value: str, body: str) -> frozenset[str]:
    """Under which keys the parts of this value stood in an object that was taken apart, or nothing where that is not all there is to it."""
    apart = re.search(rf"\{{([^{{}}]{{0,600}})\}}\s*=\s*{re.escape(name)}\s*(?:;|\n)", body)
    if not apart:
        return frozenset()
    known = {}
    for part in apart.group(1).split(","):
        key, _, other = part.split("=")[0].partition(":")
        known[(other.strip() or key.strip())] = key.strip()
    roots = {p.replace("?", "").split(".")[0].split("[")[0] for p in _parts(value)}
    return frozenset(known[r] for r in roots) if roots and roots <= known.keys() else frozenset()


_A_HELPER = re.compile(r"\(?\s{0,9}(?:await\s{1,9})?((?:[\w$]{1,60}\.){0,3}[\w$]{1,80})\s*\(")


def look(h, helpers: Helpers, out) -> None:
    """The findings for one route."""
    from .handed import is_choice

    if h.src.client or h.kind == "page" and "arams" not in h.src.text:
        return
    js, body, text = h.src.lang == "js", h.body, h.src.text
    params = [p for p in h.params if js or not re.search(rf"\b{re.escape(p)}\s*:\s*(?:int|float|bool|UUID|uuid\.UUID|date|datetime)\b", body[:3000])]
    if not js:  # a plain part of an address holds no slash; <path:name> and {name:path} do
        params = [p for p in params if not re.search(rf"[<{{]\s*(?:\w+:)?{re.escape(p)}\s*[>}}]", h.path) or re.search(rf"<path:{re.escape(p)}>|\{{{re.escape(p)}:path\}}", h.path)]

    else:  # @Param('id', ParseUUIDPipe) id
        head = text[max(0, h.start - 1500):h.start]
        params = [p for p in params if not re.search(rf"\bParse(?:Int|Float|UUID|Enum|Bool)Pipe\b[^,\n]{{0,60}}\)\s*{re.escape(p)}\b", head)]
    if not js:
        params = [p for p in params if not (m := re.search(rf"\b{re.escape(p)}\s*:\s*([\w.]+\[?)", body[:3000])) or not is_choice(m.group(1), helpers)]

    def loose(kind: str):
        def drop(name: str, value: str) -> str:
            if _CAST.match(value.strip()):
                return "0"  # a number or a UUID names no file and no command
            m = _A_HELPER.match(value.strip())
            for known in helpers.by_name(m.group(1), text)[:3] if m else ():
                s = helpers.summary(known)
                if not s.gives_back or kind in s.checks:
                    return "0"  # what a function made itself, or has looked at
                given = _call_args(value, value.find("(", m.end() - 1), not js)
                if re.fullmatch(r"\s*(?:req|request|c|ctx|event)\s*(?:,[^\n]*)?", given):
                    return "req.body" if js else "request.json"  # parseBody(req) gives the body back
                return "(" + given + ")"  # getFilePath(name) looks nothing up
            return value

        return (_js_taint if js else _py_taint)(body, tuple(params), drop)

    kinds = {k: loose(k) for k in ("command", "file", "address")}
    for kind, at, by, _ in ends(text, h.start, h.end, js, kinds["command"], helpers, 0, kinds):
        out.add(R_REACH, SEVERITY[kind], h.src, h.start + at, SAID[kind] + (f" ({by})" if by else ""))
