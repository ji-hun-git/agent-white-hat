"""What the tools of a server written in JavaScript or TypeScript do with the words the model gives them: the same question as in pytools, asked
without a parser. The text is read once with its strings and comments blanked and its brackets paired; from there the handler of each tool is
followed over names, templates, renamed imports and the server's own functions to a shell command or the name of a file."""
from __future__ import annotations

import re
from typing import NamedTuple

from ..deobfuscate import deobfuscate
from ..lexspans import COMMENT, REGEX, STRING, TEMPLATE, UNSURE, spans_of
from .pytools import CHECKERS, RUNS_TEXT, SHELLS

_NAME = r"[A-Za-z_$][\w$]{0,80}"
_TOOL = re.compile(r"(?:\.\s?(?:registerTool|tool|addTool|setRequestHandler|registerResource|resource|addResourceTemplate)|(?<![\w$.])(?:tool|dynamicTool|createTool|defineTool|zodFunction|betaZodTool|new\s{1,9}(?:DynamicStructuredTool|DynamicTool|FunctionTool)))\s?(?:<[^<>\n;]{0,200}>)?\(")
_KEY_OF_HANDLER = re.compile(r"(?<![\w$.])(?:execute|handler|func|run|callback|cb|load|function)\s?(?=[:(,}])")
_TOKEN = re.compile(rf"(?:(?<![\w$.])|(?<=\.\.\.))({_NAME}(?:\s?[?!]{{0,2}}\.\s?{_NAME}|!?\[\"{_NAME}\"\]){{0,8}})|(?<=[)\]/\"'`}}])\s{{0,40}}\??\.\s?({_NAME})|\$\{{|[(){{}}\[\]]")
_SET = re.compile(rf"(?<![\w$.])(?:(?:const|let|var)\s{{1,9}})?(?:(\{{)|(\[)|((?:this\.)?{_NAME}))")
_PUT = re.compile(rf"(?:(?<![\w$.])(?:const|let|var)\s{{1,9}}(?=[{{\[A-Za-z_$])|(?<![\w$.])(?=(?:this\.)?{_NAME}\s?\+?=[^=>]))")
_LOOP = re.compile(rf"\bfor\s?\(\s?(?:const|let|var)\s{{1,9}}({_NAME})\s{{1,9}}of\b")
_PUSH = re.compile(rf"(?<![\w$.])({_NAME})\s?\.\s?(?:push|unshift)\s?\(")
_FUNCTION = re.compile(rf"(?<![\w$.])function\s?\*?\s?({_NAME})\s?(?:<[^<>\n]{{0,200}}>)?\s?(?=\()|(?<![\w$.])({_NAME})\s?(?::\s?[^=;\n]{{1,200}})?=\s?(?:async\s{{0,9}})?(?=function\b|\(|{_NAME}\s?=>)|(?m:^)[^\S\n]{{0,40}}(?:(?:public|private|protected|static|async|override)\s{{1,9}}){{0,4}}({_NAME})\s?(?=\([^\n]{{0,400}}\{{[^\S\n]*$)", re.M)
_CONSTANT = re.compile(rf"(?<![\w$.])(?:const|let|var)\s{{1,9}}({_NAME})\s?(?::[^=;\n]{{1,200}})?=(?![=>])")
_CAST = re.compile(rf"\(\s?({_NAME}(?:\s?[?!]?\.\s?{_NAME}){{0,5}})\s{{1,9}}as\s{{1,9}}(?:[^(){{}}]|\{{[^(){{}}]{{0,300}}\}}){{1,300}}\)")
_RETURNS = re.compile(r"(?<![\w$.])return\b")
_NO_METHODS = frozenset(("if", "for", "while", "switch", "catch", "return", "function", "with", "constructor", "super", "await"))

_PASSES = frozenset(("trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "replace", "replaceAll", "slice", "substring", "substr", "split", "join", "concat", "String", "toString", "resolve", "normalize", "filter", "map", "flat",
                     "from", "stringify", "decodeURIComponent", "decodeURI", "values", "entries", "assign", "parse", "safeParse", "parseAsync", "format", "at", "pop", "shift", "padEnd", "padStart", "URL", "fileURLToPath", "dirname", "raw", "expandHome",
                     "expandTilde", "untildify", "quoteattr"))
_ONE_NAME = frozenset(("basename",))
_MEMBER = frozenset(("test", "includes", "has", "indexOf", "match", "matchAll", "exec", "hasOwn", "hasOwnProperty", "isInteger", "isUUID", "isAlphanumeric", "isNaN"))
_EXECS = frozenset(("exec", "execSync", "execAsync", "execPromise", "execP"))
_SPAWNS = frozenset(("spawn", "spawnSync", "execFile", "execFileSync", "execa", "execaSync", "execFileAsync", "spawnAsync"))
_OPENS = re.compile(r"^(?:readFile|writeFile|appendFile|unlink|createReadStream|createWriteStream|rm|readdir|opendir|open|rename|copyFile|readTextFile|writeTextFile|readJson|writeJson|outputFile|cp|mkdir)(?:Sync)?$")
_FILE_HOLDERS = frozenset(("fs", "fsp", "fsPromises", "promises", "fse", "Deno", "fs_1", "promises_1", "nodeFs", "node_fs_1", "fsExtra", "fsSync"))
_BARE_OPENS = re.compile(r"^(?:readFile|writeFile|appendFile|unlink|createReadStream|createWriteStream|readdir|readTextFile|writeTextFile|copyFile)(?:Sync)?$")
_ONLY_NUMBERS = re.compile(r"(?<![\w$])([\w$]{1,60})\??\s?:\s?(?:number|boolean|Date|bigint)\b(?!\s?\[)")
_BOUNDED_KIND = re.compile(r"\bz\w{0,3}\s?\.\s?(?:coerce\s?\.\s?)?(?:number|boolean|enum|nativeEnum|literal|int|uuid|date|bigint|iso)\b|\.\s?(?:regex|uuid|datetime|ip|cuid2?|nanoid)\s?\(|^\s*(?:Type|t)\s?\.\s?(?:Number|Integer|Boolean|Literal|Enum)\b")
_FREE_KIND = re.compile(r"\bz\w{0,3}\s?\.\s?(?:string|any|unknown|record)\b")
_USED_AS_QUESTION = re.compile(r"\s{0,20}(?:\?(?![.?])|[!=]==?|&&|[<>]=?(?!=))")


class Risk(NamedTuple):
    pos: int
    kind: str  # "shell", "file"
    name: str
    whole: bool


class Value(NamedTuple):
    level: str  # "request" (.params), "params" (.arguments), "object" (one field per parameter), "words"
    origin: str
    pasted: bool = False
    bounded: frozenset = frozenset()
    file_ok: bool = False


class _Source:
    """The text with strings and comments blanked, each bracket's partner, and where the functions and constants stand."""

    def __init__(self, text: str, path: str):
        out, last = [], 0
        spans = spans_of(text, path)
        for start, end, kind in spans.items if spans else ():
            out.append(text[last:start])
            said, last = text[start:end], end
            if kind == COMMENT:
                out.append(re.sub(r"[^\n]", " ", said))
            elif kind == TEMPLATE:  # `git log ${   }  `
                tail = 2 if said.endswith("${") else 1
                out.append(said[0] + re.sub(r"[^\n]", " ", said[1:-tail]) + said[-tail:])
            elif kind == STRING and text[start - 1:start] == "[" and text[end:end + 1] == "]" and re.fullmatch(_NAME, said[1:-1]):
                out.append('"' + said[1:-1] + '"')
            elif kind in (STRING, REGEX, UNSURE) and len(said) > 1:
                out.append(said[0] + " " * (len(said) - 2) + (said[-1] if kind == STRING else "/"))
            else:
                out.append(said)
        out.append(text[last:])
        self.raw = text
        self.code = _CAST.sub(lambda m: " " * (len(m.group()) - len(m.group(1))) + m.group(1), "".join(out))
        self.partner: dict[int, int] = {}
        opened: list[int] = []
        for m in re.finditer(r"[(){}\[\]]", self.code):
            if m.group() in "({[":
                opened.append(m.start())
            elif opened:
                self.partner[opened.pop()] = m.start()
        self.functions: dict[str, list[int]] = {}
        for m in _FUNCTION.finditer(self.code):
            name = m.group(1) or m.group(2) or m.group(3)
            if name not in _NO_METHODS:
                self.functions.setdefault(name, []).append(m.start() if m.group(1) else m.end())
        self.constants = {m.group(1): m.end() for m in _CONSTANT.finditer(self.code)}

    def close(self, opened: int) -> int:
        """The end of the text is not it: a bracket that never closes is no code, and what follows is read as it stands."""
        return self.partner.get(opened, min(len(self.code), opened + 400))

    def parts(self, a: int, b: int, by: str = ",") -> list[tuple[int, int]]:
        """[a, b) taken apart at its own commas."""
        out, at, k = [], a, a
        for _ in range(100_000):
            m = _STOP.search(self.code, k, b)
            if m is None:
                break
            if m.group() in "({[":
                k = min(self.close(m.start()) + 1, b)
                continue
            if m.group() in by:
                out.append((at, m.start()))
                at = m.end()
            k = m.end()
        if self.code[at:b].strip():
            out.append((at, b))
        return out

    def expression(self, at: int, end: int) -> int:
        """Where the expression that begins at `at` ends: at ; or , or a bracket of its surroundings, or a line that nothing continues."""
        k = at
        while k < end:
            m = _EXPRESSION_STOP.search(self.code, k, end)
            if m is None:
                return end
            c = m.group()
            if c in "({[":
                k = self.close(m.start()) + 1
            elif c == "\n":
                before, after = self.code[at:m.start()].rstrip()[-1:], self.code[m.end():m.end() + 200].lstrip()[:1]
                if before and before not in "+=(,?:&|<>-" and after not in ("+", ".", "?", ":", "&", "|", "`") or not after:
                    return m.start()
                k = m.end()
            else:
                return m.start()
        return end

    def function(self, at: int, end: int) -> tuple[list[tuple[int, int]], int, int] | None:
        """(parameters, start and end of the body) of the function written at `at`."""
        m = _FUNCTION_HEAD.match(self.code, at, end)
        if m is None:
            return None
        if m.group(1):  # x => ...
            params, k = [(m.start(1), m.end(1))], m.end()
        else:
            opened = m.end() - 1
            closed = self.close(opened)
            params, k = self.parts(opened + 1, closed), closed + 1
            while k < end:  # the type of what comes back: Promise<{ text: string }>
                c = self.code[k]
                if c == "{":
                    if self.code[opened + 1:k].rstrip()[-1:] in ":<|&,(" and self.code[k - 1:k] != ")":
                        k = self.close(k) + 1
                        continue
                    return params, k + 1, self.close(k)
                if self.code.startswith("=>", k):
                    k += 2
                    break
                if c in ";,)" and "<" not in self.code[closed:k]:
                    return None
                k += 1
        opened = _SKIP.match(self.code, k).end()
        if self.code[opened:opened + 1] == "{":
            return params, opened + 1, self.close(opened)
        return params, opened, self.expression(opened, end)


_STOP = re.compile(r"[,;({\[]")
_EXPRESSION_STOP = re.compile(r"[,;(){}\[\]\n]")
_SKIP = re.compile(r"\s*")
_FUNCTION_HEAD = re.compile(rf"\s{{0,99}}(?:async\b\s{{0,9}})?(?:function\b\s?\*?\s?(?:{_NAME}\s?)?(?:<[^<>\n]{{0,200}}>)?\s?\(|(?:<[^<>\n]{{0,200}}>)?\s?\(|({_NAME})\s?=>)")


class _Server:
    def __init__(self, text: str, path: str):
        self.src = _Source(text, path)
        self.risks: list[Risk] = []
        self.work, self.most = 0, max(3_000_000, 8 * len(text))
        self.known: dict = {}
        self.execs, self.spawns, self.shells = set(_EXECS), set(_SPAWNS), {"child_process", "cp", "childProcess", "child_process_1", "node_child_process_1", "shell", "shelljs", "sh"}
        self.renamed()

    def renamed(self) -> None:
        """const run = promisify(exec); import { execSync as run } from "child_process"; const { exec: sh } = require(...)"""
        raw = self.src.raw
        for m in re.finditer(r"(?:import|const|let|var)\s{1,9}(?:(\{[^{}]{1,400}\})|(?:\*\s?as\s{1,9})?([\w$]{1,60}))\s?(?:from|=\s?(?:await\s{1,9}import|require)\s?\()\s?[\"'](?:node:)?(?:child_process|execa|shelljs|zx)[\"']", raw):
            if m.group(2):
                self.shells.add(m.group(2))
            for real, _, name in re.findall(r"([\w$]{1,60})\s?(:|\bas\b)\s?([\w$]{1,60})", m.group(1) or ""):
                (self.execs if real in _EXECS else self.spawns if real in _SPAWNS else set()).add(name)
        for m in re.finditer(r"(?<![\w$.])([\w$]{1,60})\s?(?::[^=;\n]{1,120})?=\s?(?:[\w$]{1,40}\.)?promisify\s?\(\s?(?:[\w$]{1,40}\.)?([\w$]{1,60})\s?\)", self.src.code):
            (self.execs if m.group(2) in self.execs else self.spawns if m.group(2) in self.spawns else set()).add(m.group(1))

    # ------------------------------------------------------------------------------------------- the tools

    def handler(self, a: int, b: int, deep: int = 0) -> list[tuple]:
        """The function an argument is: written there, named, or handed through a wrapper."""
        if found := self.src.function(a, b):
            return [found]
        said = self.src.code[a:b].strip()
        if re.fullmatch(rf"(?:this\.)?{_NAME}(?:\.bind\(this\))?", said):
            name = said.replace("this.", "").split(".")[0]
            return [f for p in self.src.functions.get(name, ())[:3] if (f := self.src.function(p, len(self.src.code)))]
        m = re.match(r"\s*[\w$.]{1,80}\s?(?:<[^<>\n]{0,200}>)?\(", self.src.code[a:b])
        if m and deep < 3:
            for x, y in self.src.parts(a + m.end(), min(b, self.src.close(a + m.end() - 1))):
                if found := self.handler(x, y, deep + 1):
                    return found
        return []

    def bounded(self, a: int, b: int, deep: int = 0) -> set[str]:
        """The parameters whose schema leaves no room for a command: numbers, one of a few words, text that fits a pattern."""
        code, out = self.src.code, set()
        for m in re.finditer(rf"(?<![\w$.])({_NAME})\s?:\s?(?=[\w$])", code[a:b]):
            start = a + m.end()
            end = self.src.expression(start, b)
            said = code[start:min(end, start + 600)]
            if re.fullmatch(rf"{_NAME}(?:\.(?:optional|default|nullable|describe)\s?\([^()]{{0,80}}\)){{0,3}}", said.strip()) and deep < 3:
                known = self.src.constants.get(re.match(_NAME, said.strip()).group())
                said = code[known:min(self.src.expression(known, len(code)), known + 600)] if known else said
            if _BOUNDED_KIND.search(said) and (not _FREE_KIND.search(said) or re.search(r"\.\s?(?:regex|uuid|datetime|ip|cuid2?|nanoid)\s?\(", said)):
                out.add(m.group(1))
        for name in set(re.findall(rf"(?:inputSchema|parameters|schema|paramsSchema|input)\s?:\s?({_NAME})|(?:^|,)\s{{0,40}}({_NAME})\s?(?=,|$)|\btypeof\s{{1,9}}({_NAME})", code[a:b])) if deep < 3 else ():
            for n in name:
                if n and n in self.src.constants:
                    at = self.src.constants[n]
                    out |= self.bounded(at, self.src.expression(at, len(code)), deep + 1)
        return out

    def judge(self) -> list[Risk]:
        src = self.src
        for m in _TOOL.finditer(src.code):
            opened = m.end() - 1
            args = src.parts(opened + 1, src.close(opened))
            level = "request" if "setRequestHandler" in m.group() else "object"
            for a, b in args[::-1][:1] if level == "request" or len(args) > 1 else args:
                kinds, found = (opened + 1, a), self.handler(a, b)
                if not found and src.code[a:b].lstrip()[:1] == "{":
                    kinds = (a, b)
                    inside = _SKIP.match(src.code, a).end() + 1
                    for x, y in src.parts(inside, src.close(inside - 1)):
                        k = _KEY_OF_HANDLER.search(src.code, x, y)
                        if k and not re.search(r"[:({]", src.code[x:k.start()]):
                            at = k.end() + 1 if src.code[k.end():k.end() + 1] == ":" else k.end()
                            found = self.handler(at, y) if at < y else self.handler(k.start(), k.end())
                            break
                for params, start, end in found:
                    if params:
                        limits = frozenset(self.bounded(*kinds)) if level == "object" else frozenset()
                        _Run(self, start, end, self.taken(params[0], Value(level, src.code[slice(*params[0])].split(":")[0].strip(" {}")[:40], bounded=limits))).go()
        return sorted(set(self.risks))

    def taken(self, param: tuple[int, int], value: Value) -> dict[str, Value]:
        """The names a parameter brings: args, or { formula, count = 1 }: { formula: string; count: number }."""
        code = self.src.code
        a = _SKIP.match(code, param[0]).end()
        if code[a:a + 1] == "{":
            kinds = code[self.src.close(a) + 1:param[1]]
            typed = set(_ONLY_NUMBERS.findall(kinds))
            for name in re.findall(rf"\btypeof\s{{1,9}}({_NAME})", kinds):
                if name in self.src.constants:
                    typed |= self.bounded(self.src.constants[name], self.src.expression(self.src.constants[name], len(code)))
            return self.apart(a, value._replace(bounded=value.bounded | typed))
        m = re.compile(_NAME).match(code, a, param[1])
        typed = set(_ONLY_NUMBERS.findall(code[m.end():param[1]])) if m else set()
        return {m.group(): value._replace(bounded=value.bounded | typed)} if m else {}

    def apart(self, opened: int, value: Value) -> dict[str, Value]:
        out = {}
        for a, b in self.src.parts(opened + 1, self.src.close(opened)):
            m = re.match(rf"\s*(\.\.\.)?({_NAME})\s?(?::\s?(?:({_NAME})|(\{{)))?", self.src.code[a:b])
            if not m:
                continue
            inner = value if m.group(1) else self.step(value, m.group(2))
            if inner and m.group(4):
                out |= self.apart(a + m.start(4), inner)
            elif inner:
                out[m.group(3) or m.group(2)] = inner
        return out

    @staticmethod
    def step(value: Value | None, name: str) -> Value | None:
        """What value.name is."""
        if value is None:
            return None
        if value.level == "request":
            return value._replace(level="params") if name == "params" else None
        if value.level == "params":
            return None if name in ("name", "_meta", "task") else value._replace(level="object") if name in ("arguments", "args", "input") else Value("words", name)
        if value.level == "object":
            return None if name in value.bounded else value if name == "data" and value.origin.startswith("=") else Value("words", name)
        return None if name in ("length", "size") else value

    def gives(self, name: str) -> bool:
        """Whether a function of the server hands back what it was given."""
        key = ("gives", name)
        if key not in self.known:
            self.known[key] = False
            told = list(self.risks)
            for p in self.src.functions[name][:3]:
                if (f := self.src.function(p, len(self.src.code))) and f[0]:
                    env = {}
                    for param in f[0]:
                        env |= self.taken(param, Value("words", "x"))
                    self.known[key] |= _Run(self, f[1], f[2], env, deep=4).go(look=False)
            self.risks = told
        return self.known[key]


class _Run:
    """One function body with the model's words in some of its names."""

    def __init__(self, server: _Server, start: int, end: int, names: dict[str, Value], command_ok=(), file_ok=(), deep: int = 0):
        self.server, self.src, self.start, self.end, self.names = server, server.src, start, end, names
        self.command_ok, self.file_ok, self.deep = set(command_ok), set(file_ok), deep
        self.tables: dict[str, str] = {}

    def look(self, path: str) -> tuple[Value | None, str]:
        """(value, last word) of a.b.c; a method at the end is not taken as a field."""
        words = re.findall(r"[\w$]+", path)
        if words[0] == "this" and len(words) > 1:
            words = words[1:]
        value = self.names.get(words[0])
        for w in words[1:]:
            value = self.server.step(value, w)
        return value, words[-1]

    def carried(self, a: int, b: int) -> Value | None:
        """The model's words in what the expression in [a, b) gives."""
        code, frames, found = self.src.code, [], None
        self.server.work += b - a
        if self.server.work > self.server.most:
            return None
        joined = None
        for m in _TOKEN.finditer(code, a, b):
            said, path = m.group(), m.group(1)
            if path:
                called = code[m.end():m.end() + 1] == "("
                words = re.findall(r"[\w$]+", path)
                value = self.look(path.rsplit(".", 1)[0] if "." in path else "")[0] if called and len(words) > 1 else None if called else self.look(path)[0]
                if value and all(f for f in frames) and not (called and words[-1] not in _PASSES) and not (not called and (_USED_AS_QUESTION.match(code, m.end(), b) or code[max(a, m.start() - 6):m.start()].rstrip().endswith("=="))):
                    if any(f == "one name" for f in frames):
                        value = value._replace(file_ok=True)
                    if called and words[-1].startswith("replace") and re.match(r"\(\s?/\[\^", self.src.raw[m.end():m.end() + 6]):
                        value = None  # everything but letters and digits is taken out
                    if value and (found is None or not self.dangerous(found, "shell")):
                        found = value
                pending = words[-1] if called else ""
                if called:
                    frames.append(self.frame(pending, words))
                    frames.append("called")
            elif m.group(2):
                if code[m.end():m.end() + 1] == "(":
                    frames.append(self.frame(m.group(2), [m.group(2)]))
                    frames.append("called")
            elif said in ("(", "[", "{", "${"):
                if said == "(" and frames and frames[-1] == "called":
                    frames[-1] = "("  # the frame of the callee stays below it
                elif said == "[" and re.search(r"[\w$)\]]\s?$", code[max(a, m.start() - 2):m.start()]):
                    frames.append("")  # COMMANDS[name]: what comes back is the server's own
                else:
                    frames.append(said)
            elif frames:
                last = frames.pop()
                if last == "(" and said == ")" and frames and frames[-1].endswith(("calls", "name")) or last == "(" and frames and frames[-1] == "":
                    frames.pop()
        if found is None:
            return None
        if joined is None:
            joined = "${" in code[a:b] or bool(re.search(r"\+|\b(?:join|concat)\s?\(|\bresolve\s?\([^(),]{0,120},", code[a:b]))
        return found._replace(level="words", pasted=True) if joined else found

    def frame(self, name: str, words: list[str]) -> str:
        """Whether what goes into a call comes out of it: "" when not."""
        if name in _ONE_NAME:
            return "one name"
        if name in _PASSES or name in self.server.src.functions and len(words) <= 2 and self.server.gives(name):
            return "calls"
        return ""

    def dangerous(self, v: Value | None, kind: str) -> bool:
        return v is not None and v.level in ("words", "object") and (v.origin not in self.command_ok if kind == "shell" else not v.file_ok and v.origin not in self.file_ok)

    def tell(self, at: int, kind: str, v: Value | None) -> None:
        if v is not None and self.dangerous(v, kind) and v.level == "words":
            self.server.risks.append(Risk(at, kind, v.origin, not v.pasted))

    def go(self, look: bool = True) -> bool:
        self.server.work += self.end - self.start
        if self.server.work > self.server.most or self.deep > 6:
            return False
        code = self.src.code
        for _ in range(3):
            size = len(self.names)
            self.assignments()
            if len(self.names) == size:
                break
        if not look:
            ways = [(m.end(), self.src.expression(m.end(), self.end)) for m in _RETURNS.finditer(code, self.start, self.end)]
            return any(self.carried(a, b) for a, b in ways or [(self.start, self.end)])
        self.checks()
        self.calls()
        return False

    def assignments(self) -> None:
        code = self.src.code
        for m in _PUT.finditer(code, self.start, self.end):
            at = m.end()
            opened = code[at:at + 1] in ("{", "[")
            name = None if opened else re.compile(rf"(?:this\.)?({_NAME})").match(code, at)
            after = self.src.close(at) + 1 if opened else name.end()
            e = re.compile(r"\s{0,20}(?::(?:[^=;\n{}]|\{[^{}]{0,400}\}){1,400})?(\+?)=(?![=>])").match(code, after, self.end)
            if not e:
                continue
            end = self.src.expression(e.end(), self.end)
            if table := re.match(rf"\s?({_NAME})\s?\[", code[e.end():end]):
                if not opened:
                    self.tables[name.group(1)] = table.group(1)
            value = self.carried(e.end(), end)
            if value is None:
                continue
            if schema := re.search(rf"({_NAME})\s?\.\s?(safeParse|parse)\w{{0,5}}\s?\(", code[e.end():end]):
                known = self.src.constants.get(schema.group(1))
                if known and value.level == "object":
                    value = value._replace(bounded=value.bounded | self.server.bounded(known, self.src.expression(known, len(code))), origin="=" + value.origin if schema.group(2) == "safeParse" else value.origin)
            if opened and code[at] == "{":
                self.names |= {k: v for k, v in self.server.apart(at, value).items() if k not in self.names}
            elif opened:
                for a, b in self.src.parts(at + 1, self.src.close(at)):
                    self.names.setdefault(code[a:b].strip(), value)
            elif name.group(1) not in self.names:
                self.names[name.group(1)] = value._replace(pasted=True) if e.group(1) else value
        for m in _LOOP.finditer(code, self.start, self.end):
            if (value := self.carried(m.end(), self.src.expression(m.end(), self.end))) and m.group(1) not in self.names:
                self.names[m.group(1)] = value
        for m in _PUSH.finditer(code, self.start, self.end):
            if m.group(1) not in self.names and (value := self.carried(m.end(), self.src.close(m.end() - 1))):
                self.names[m.group(1)] = value

    def checks(self) -> None:
        """Which of the values are looked at before they are used."""
        code = self.src.code
        for m in _TOKEN.finditer(code, self.start, self.end):
            path, tail = m.group(1), m.group(2)
            if not (path or tail):
                continue
            if code[m.end():m.end() + 1] != "(":
                if path and re.match(r"\s{1,9}in\s{1,9}[A-Za-z_$]", code[m.end():m.end() + 24]) and (v := self.look(path)[0]):
                    self.command_ok.add(v.origin)
                    self.file_ok.add(v.origin)
                continue
            name = re.findall(r"[\w$]+", path or tail)[-1]
            opened, closed = m.end(), self.src.close(m.end())
            whose = self.look(path.rsplit(".", 1)[0])[0] if path and "." in path else None
            if whose:
                said = self.src.raw[opened + 1:closed].strip()
                if name in ("match", "search"):
                    self.command_ok.add(whose.origin)
                    self.file_ok.add(whose.origin)
                elif name in ("includes", "indexOf", "startsWith"):
                    if said[:1] not in "\"'`" or said.strip("\"'`") in ("..", "/", "\\\\", "../"):
                        self.file_ok.add(whose.origin)
                    elif re.search(r"[;&|$`<>]", said):
                        self.command_ok.add(whose.origin)
                continue
            low = name.lower()
            if name in self.server.execs and not tail and (not path or "." not in path or re.findall(r"[\w$]+", path)[-2] in self.server.shells):
                continue  # exec(`...`) starts something, /^v\d+/.exec(x) looks at it
            if name in _MEMBER or name in ("relative",) or any(w in low for w in CHECKERS) :
                for t in _TOKEN.finditer(code, opened, closed):
                    if t.group(1) and (v := self.look(t.group(1))[0]) and v.level == "words":
                        self.file_ok.add(v.origin)
                        if name != "relative":
                            self.command_ok.add(v.origin)

    def calls(self) -> None:
        code, raw = self.src.code, self.src.raw
        for m in re.compile(rf"(?:(?<![\w$.])({_NAME}(?:\s?[?!]?\.\s?{_NAME}){{0,4}})|\bpromisify\s?\(\s?(?:[\w$]{{1,40}}\.)?exec\s?\)|(?<![\w$.])({_NAME})\s?\[[^\[\]\n]{{1,80}}\])\s?\(|\(\s?0\s?,\s?({_NAME}\.{_NAME})\s?\)\s?\(").finditer(code, self.start, self.end):
            opened = m.end() - 1
            closed = self.src.close(opened)
            words = re.findall(r"[\w$]+", m.group(1) or m.group(3) or "")
            name, holder = words[-1] if words else "", words[-2] if len(words) > 1 else ""
            args = self.src.parts(opened + 1, closed)
            if not args:
                continue
            own = [] if holder and holder not in ("this", "self") and name not in ("call", "apply") else self.src.functions.get(name, [])
            if m.group(2) or name in self.tables:
                own = self.held(m.group(2) or self.tables[name])
            if own and name not in _EXECS:
                self.enter(own, args)
            elif not words and not m.group(2) or name in self.server.execs and (not holder or holder in self.server.shells) or name == "execCommand" or name == "exec" and "ssh2" in raw[:20_000] and holder in ("conn", "client", "ssh", "connection"):
                self.tell(m.start(), "shell", self.carried(*args[0]))
            elif name in self.server.spawns or holder == "Bun" and name in ("spawn", "spawnSync"):
                self.spawn(m.start(), args, raw[opened:closed], raw)
            elif holder in _FILE_HOLDERS and _OPENS.match(name) or not holder and _BARE_OPENS.match(name) or holder == "Bun" and name in ("file", "write"):
                self.tell(m.start(), "file", self.carried(*args[0]))

    def spawn(self, at: int, args: list, said: str, raw: str) -> None:
        if re.search(r"\bshell\s?:\s?(?:true|[\"'])", said):
            for a, b in args[:2]:
                if v := self.carried(a, b):
                    self.tell(at, "shell", v._replace(pasted=True))
                    return
        lists = [self.src.parts(a + self.src.code[a:b].index("[") + 1, self.src.close(a + self.src.code[a:b].index("["))) for a, b in args[:2] if self.src.code[a:b].lstrip()[:1] == "["]
        items = [*(args[:1] if self.src.code[slice(*args[0])].lstrip()[:1] != "[" else []), *(lists[0] if lists else [])]
        words = [raw[a:b].strip().strip("\"'`").lower() for a, b in items]
        if words and words[0].replace("\\", "/").rsplit("/", 1)[-1] in SHELLS:
            k = next((n for n, w in enumerate(words) if w in RUNS_TEXT), None)
            if k is not None and k + 1 < len(items):
                self.tell(at, "shell", self.carried(*items[k + 1]))

    def held(self, table: str) -> list[int]:
        """The functions of const handlers = { read: readNote, ... }"""
        at = self.src.constants.get(table)
        if at is None:
            return []
        said = self.src.code[at:min(self.src.expression(at, len(self.src.code)), at + 20_000)]
        return [p for n in dict.fromkeys(re.findall(rf"[:,{{]\s{{0,40}}({_NAME})\s?(?=[,}}])", said)) for p in self.src.functions.get(n, ())][:40]

    def enter(self, own: list[int], args: list) -> None:
        given = [self.carried(a, b) for a, b in args]
        if not any(given):
            return
        for p in own[:40]:
            f = self.src.function(p, len(self.src.code))
            if not f:
                continue
            names: dict[str, Value] = {}
            for (a, _), param, value in zip(args, f[0], given, strict=False):
                at = _SKIP.match(self.src.code, a).end()
                if self.src.code[at:at + 1] == "{" and self.src.code[slice(*param)].lstrip()[:1] == "{":  # run({ cmd, cwd })
                    for x, y in self.src.parts(at + 1, self.src.close(at)):
                        key = re.match(rf"\s*({_NAME})\s?(:)?", self.src.code[x:y])
                        if key and (v := self.carried(x + key.end() if key.group(2) else x, y)):
                            names[key.group(1)] = v
                elif value:
                    names |= self.server.taken(param, value)
            key = (p, frozenset(names.items()), frozenset(self.command_ok), frozenset(self.file_ok))
            if names and key not in self.server.known:
                self.server.known[key] = True
                _Run(self.server, f[1], f[2], names, self.command_ok, self.file_ok, self.deep + 1).go()


def risks(text: str, path: str) -> tuple[list[Risk], bool]:
    """(where a tool's parameter ends in a shell command or a file name, whether everything was followed)."""
    server = _Server(deobfuscate(text, path), path)
    try:
        found = server.judge()
    except RecursionError:
        return sorted(set(server.risks)), False
    return found, server.work <= server.most
