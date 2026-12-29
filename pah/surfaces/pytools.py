"""What the tools of a server written in Python do with the words the model gives them, followed through the syntax tree: from the parameter over
names, joined text and the server's own helper functions to a shell command or the name of a file. A type that leaves no room for a command, a
list of what is allowed, quoting, and a look at where a path ends up all end the search, as they end the danger."""
from __future__ import annotations

import ast
from typing import NamedTuple

from ..deobfuscate import deobfuscate
from ..lazyre import lazy
from ..pyflow import parse

GIVEN_TO_A_MODEL = frozenset(("tool", "resource", "prompt", "call_tool"))
# decorators and calls of the libraries for agents
ANY_TOOL = GIVEN_TO_A_MODEL | {"function_tool", "tool_plain", "ai_function", "kernel_function", "beta_tool", "llm_tool", "register_tool", "register_for_llm"}

_PLAIN_TYPES = frozenset(("int", "float", "bool", "complex", "Decimal", "UUID", "date", "datetime", "timedelta", "time", "Literal", "IPv4Address", "IPv6Address", "None", "NoneType",
                          "PositiveInt", "NonNegativeInt", "conint", "confloat"))
_HOLDS_TYPES = frozenset(("Optional", "Union", "list", "List", "tuple", "Tuple", "set", "Set", "frozenset", "Sequence", "Iterable"))
# what comes back holds what was put in
_PASSES = frozenset(("strip", "lstrip", "rstrip", "lower", "upper", "casefold", "title", "replace", "format", "split", "rsplit", "splitlines", "partition", "rpartition", "encode", "decode", "removeprefix", "removesuffix",
                     "join", "str", "Path", "PurePath", "PosixPath", "expanduser", "expandvars", "resolve", "absolute", "abspath", "realpath", "normpath", "fspath", "joinpath", "with_suffix", "with_name", "as_posix",
                     "get", "pop", "copy", "model_dump", "dict", "items", "values", "dumps", "dedent", "list", "tuple", "sorted", "text", "ljust", "zfill", "getattr", "dirname", "cast", "or_"))
_NUMBER_OR_QUOTED = frozenset(("int", "float", "bool", "len", "abs", "round", "hash", "id", "ord", "UUID", "ip_address", "ip_network", "Decimal", "quote", "quote_plus", "shellescape", "sub", "hexdigest", "isoformat", "sha256", "md5"))
_ONE_NAME = frozenset(("basename", "secure_filename"))
_LOOKS_AT = frozenset(("match", "fullmatch", "search", "isalnum", "isdigit", "isnumeric", "isdecimal", "isidentifier", "isalpha", "ip_address", "ip_network", "UUID"))
_STAYS_INSIDE = frozenset(("is_relative_to", "relative_to", "commonpath", "commonprefix"))
CHECKERS = ("valid", "check", "safe", "sanit", "allow", "assert", "ensure", "verify", "secure", "permitted", "authori", "is_inside", "within")
_NO_CHECKERS = frozenset(("check_output", "check_call"))
SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "osascript", "ssh", "su"))
RUNS_TEXT = frozenset(("-c", "-lc", "-ic", "-command", "-e", "/c", "/k", "-cl", "-commandwithargs"))
_OPENS_ITSELF = frozenset(("read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "touch", "iterdir", "rename", "hardlink_to", "symlink_to", "mkdir"))
_OPENS_GIVEN = {"open": ("", "io", "aiofiles", "codecs", "gzip", "bz2", "lzma", "Image", "anyio", "os", "tarfile"), "remove": ("os",), "unlink": ("os",), "listdir": ("os",), "scandir": ("os",), "rmtree": ("shutil",), "copy": ("shutil",),
                "copyfile": ("shutil",), "copy2": ("shutil",), "move": ("shutil",), "open_file": ("anyio",), "read_csv": ("pd", "pandas"), "read_excel": ("pd", "pandas"), "loadtxt": ("np", "numpy"), "FileResponse": ("",)}
_A_DATABASE = lazy(r"(?i)(?:^|_)(?:db|pool|sql|conn\w*|client|session|cur|cursor|engine|pg|mysql|postgres|sqlite\w*|tx|trx|database|data_?source|duckdb|bigquery|clickhouse|warehouse|neon)$")
_SHELL_META = set(";&|$`<>()'\"\n ")
_MOST_STEPS = 400_000


class Value(NamedTuple):
    """Words of the model: which parameter, whether pasted into something, and for what they are harmless by now."""
    origin: str
    pasted: bool = False
    command_ok: bool = False
    file_ok: bool = False


class Risk(NamedTuple):
    line: int
    col: int
    kind: str  # "shell", "file", "code", "sql"
    name: str
    whole: bool  # the model writes all of it: a tool that runs commands or opens files is made for that


def _last(node: ast.AST) -> str:
    """b in a.b, a.b(...), b and b(...)."""
    if isinstance(node, ast.Call):
        node = node.func
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _owner(node: ast.AST) -> str:
    return _last(node.value) if isinstance(node, ast.Attribute) else ""


def _ends(body: list[ast.stmt]) -> bool:
    return bool(body) and (isinstance(body[-1], (ast.Raise, ast.Return, ast.Continue, ast.Break)) or isinstance(body[-1], ast.Expr) and _last(body[-1].value) in ("exit", "abort", "_exit"))


class _Server:
    def __init__(self, tree: ast.Module, asks: frozenset[str]):
        self.tree, self.asks = tree, asks
        self.functions: dict[str, list] = {}
        self.enums: set[str] = set()
        self.fields: dict[str, dict[str, ast.AnnAssign]] = {}
        self.tables: dict[str, list[str]] = {}
        self.risks: list[Risk] = []
        self.known: dict = {}
        self.steps = 0
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.ClassDef):
                if any(_last(base).endswith(("Enum", "Flag")) for base in node.bases):
                    self.enums.add(node.name)
                self.fields[node.name] = {x.target.id: x for x in node.body if isinstance(x, ast.AnnAssign) and isinstance(x.target, ast.Name)}
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Dict):
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if _last(target):
                        self.tables[_last(target)] = [_last(v) for v in node.value.values if isinstance(v, (ast.Name, ast.Attribute))]

    # ------------------------------------------------------------------------------------------- the tools

    def tools(self):
        """(function, whether it is the one door for all tools) for every function that is handed to the model."""
        given = {}
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in node.decorator_list:
                    if _last(d) in self.asks:
                        given[id(node)] = (node, _last(d) == "call_tool")
            elif isinstance(node, ast.Call):  # mcp.add_tool(f), mcp.tool()(f)
                inner = node.func
                if (_last(inner) in ("add_tool", "add_resource_fn") or isinstance(inner, ast.Call) and _last(inner) in self.asks) and node.args and isinstance(node.args[0], (ast.Name, ast.Attribute)):
                    for f in self.functions.get(_last(node.args[0]), ()):
                        given.setdefault(id(f), (f, False))
        return list(given.values())

    def bounded(self, kind: ast.AST | None, default: ast.AST | None = None) -> bool:
        """The type leaves no room for a command or a path: a number, one of a few words, text that has to fit a pattern."""
        if isinstance(default, ast.Call) and any(k.arg in ("pattern", "regex") for k in default.keywords):
            return True
        if isinstance(kind, ast.Constant) and isinstance(kind.value, str):
            try:
                kind = ast.parse(kind.value, mode="eval").body
            except (SyntaxError, ValueError, RecursionError):
                return False
        if isinstance(kind, ast.Constant):
            return kind.value is None
        if isinstance(kind, ast.BinOp) and isinstance(kind.op, ast.BitOr):
            return self.bounded(kind.left) and self.bounded(kind.right)
        if isinstance(kind, ast.Subscript):
            of, inside = _last(kind.value), kind.slice.elts if isinstance(kind.slice, ast.Tuple) else [kind.slice]
            if of == "Literal":
                return True
            if of == "Annotated":
                return self.bounded(inside[0]) or any(isinstance(x, ast.Call) and any(k.arg in ("pattern", "regex") for k in x.keywords) for x in inside[1:])
            return of in _HOLDS_TYPES and all(self.bounded(x) or isinstance(x, ast.Constant) and x.value is Ellipsis for x in inside)
        return kind is not None and (_last(kind) in _PLAIN_TYPES or _last(kind) in self.enums)

    def judge(self) -> list[Risk]:
        for f, door in self.tools():
            args = f.args
            all_args = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            defaults = dict(zip([a.arg for a in [*args.posonlyargs, *args.args]][::-1], args.defaults[::-1], strict=False)) | {a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=False) if d is not None}
            env: dict[str, Value] = {}
            for a in all_args[1:] if door and len(all_args) > 1 else all_args:
                if a.arg not in ("self", "cls", "ctx", "context") and "Context" not in (_last(a.annotation) if a.annotation is not None else "") and not self.bounded(a.annotation, defaults.get(a.arg)):
                    env[a.arg] = Value(a.arg)
            kinds = {a.arg: _last(a.annotation) for a in all_args if a.annotation is not None}
            _Run(self, env, kinds, set(), set()).body(f.body)
        return sorted(set(self.risks))


class _Run:
    """One function with the model's words in some of its names. What was looked at once (a list of what is allowed, a folder it has to stay
    in) is kept by parameter, because the check is often made on a value made from it."""

    def __init__(self, server: _Server, env: dict[str, Value], kinds: dict[str, str], command_ok: set[str], file_ok: set[str], deep: int = 0):
        self.server, self.env, self.kinds, self.command_ok, self.file_ok, self.deep = server, env, kinds, command_ok, file_ok, deep
        self.gives: Value | None = None
        self.tables: dict[str, list[str]] = {}
        self.later: list = []

    # ----------------------------------------------------------------------------------------- statements

    def body(self, body: list[ast.stmt]) -> None:
        for s in body:
            self.statement(s)
        if self.later:
            later, self.later = self.later, []
            for f in later:  # def _run(): ... inside the tool, handed to a thread
                self.body(f.body)

    def statement(self, s: ast.stmt) -> None:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.later.append(s)
        elif isinstance(s, ast.Return):
            value = self.value(s.value)
            self.gives = self.gives or value
        elif isinstance(s, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            value = self.value(s.value)
            if isinstance(s, ast.AugAssign):
                value = value and value._replace(pasted=True) or self.value(s.target)
            for target in s.targets if isinstance(s, ast.Assign) else [s.target]:
                self.put(target, value, s.value)
        elif isinstance(s, ast.If):
            self.choice(s)
        elif isinstance(s, ast.Assert):
            self.value(s.test)
            self.allowed(s.test, True)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.put(s.target, self.value(s.iter), s.iter)
            self.inside(s.body, s.orelse)
        elif isinstance(s, ast.While):
            self.value(s.test)
            self.inside(s.body, s.orelse)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                value = self.value(item.context_expr)
                if item.optional_vars is not None:
                    self.put(item.optional_vars, value, item.context_expr)
            self.inside(s.body)
        elif isinstance(s, ast.Match):
            subject = self.value(s.subject)
            for case in s.cases:
                if case.guard is not None:
                    self.value(case.guard)
                fixed = isinstance(case.pattern, (ast.MatchValue, ast.MatchOr))
                self.without(subject.origin if subject and fixed else None, case.body)
        elif isinstance(s, ast.ClassDef):
            return
        else:  # try, expression, raise, delete
            for part in ("body", "handlers", "orelse", "finalbody"):
                for x in getattr(s, part, None) or ():
                    self.inside(x.body) if isinstance(x, ast.ExceptHandler) else self.statement(x)
            for x in ast.iter_child_nodes(s):
                if isinstance(x, ast.expr):
                    self.value(x)

    def inside(self, *bodies: list[ast.stmt]) -> None:
        for body in bodies:
            for s in body:
                self.statement(s)

    def without(self, origin: str | None, body: list[ast.stmt]) -> None:
        """A branch in which the parameter is one of a few words."""
        if origin is None:
            return self.inside(body)
        new = {origin} - self.command_ok, {origin} - self.file_ok
        self.command_ok |= new[0]
        self.file_ok |= new[1]
        self.inside(body)
        self.command_ok -= new[0]
        self.file_ok -= new[1]

    def put(self, target: ast.AST, value: Value | None, said: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for x in target.elts:
                self.put(x, value, said)
        elif isinstance(target, ast.Starred):
            self.put(target.value, value, said)
        elif name := _last(target) if isinstance(target, (ast.Name, ast.Attribute)) else "":
            if value is None:
                self.env.pop(name, None)
            else:
                self.env[name] = value
            if isinstance(said, ast.Subscript) and _last(said.value) in self.server.tables or isinstance(said, ast.Call) and _last(said) == "get" and _owner(said.func) in self.server.tables:
                self.tables[name] = self.server.tables[_last(said.value) if isinstance(said, ast.Subscript) else _owner(said.func)]
            elif isinstance(said, (ast.List, ast.Tuple)) and value is not None:
                self.env[name] = value
        elif isinstance(target, ast.Subscript) and value is not None and _last(target.value):  # parts[0] = name
            self.env.setdefault(_last(target.value), value._replace(pasted=True))

    # ----------------------------------------------------------------------------------------- what is looked at

    def choice(self, s: ast.If) -> None:
        self.value(s.test)
        one_of = self.one_of(s.test)
        self.without(one_of, s.body)
        if _ends(s.body):
            self.allowed(s.test, False)
        self.inside(s.orelse)

    def one_of(self, test: ast.AST) -> str | None:
        """The parameter that is one of a few words where this holds: x == "a", x in ALLOWED."""
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            return next((x for t in test.values if (x := self.one_of(t))), None)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.Eq)):
            left, right = self.value(test.left), self.value(test.comparators[0])
            if left and not right:
                return left.origin
        return None

    def allowed(self, test: ast.AST, holds: bool) -> None:
        """What is known after `assert test` (holds) or after `if test: raise` (does not hold)."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.allowed(test.operand, not holds)
        if isinstance(test, ast.BoolOp):
            for t in test.values:
                self.allowed(t, holds)
        elif isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, left, right = test.ops[0], test.left, test.comparators[0]
            if isinstance(op, (ast.In, ast.Eq) if holds else (ast.NotIn, ast.NotEq)) and (value := self.value(left)) and not self.value(right):
                self.command_ok.add(value.origin)
                self.file_ok.add(value.origin)
            elif isinstance(op, ast.NotIn if holds else ast.In) and isinstance(left, ast.Constant) and isinstance(left.value, str) and (value := self.value(right)):
                (self.file_ok if left.value in ("..", "/", "\\", "../") else self.command_ok if set(left.value) & _SHELL_META else set()).add(value.origin)
        elif isinstance(test, ast.Call) and _last(test) in ("any", "all") and test.args and isinstance(test.args[0], (ast.GeneratorExp, ast.ListComp)):
            for name in {n.id for n in ast.walk(test.args[0]) if isinstance(n, ast.Name)} & set(self.env):
                self.command_ok.add(self.env[name].origin)
                self.file_ok.add(self.env[name].origin)

    # ----------------------------------------------------------------------------------------- expressions

    def value(self, node: ast.AST | None) -> Value | None:
        """The model's words in what an expression gives, and on the way every command and file it starts or opens."""
        self.server.steps += 1
        if node is None or self.server.steps > _MOST_STEPS:
            return None
        if isinstance(node, ast.Name):
            return self.env.get(node.id)
        if isinstance(node, (ast.Await, ast.Starred, ast.NamedExpr, ast.FormattedValue)):
            value = self.value(node.value)
            if isinstance(node, ast.NamedExpr):
                self.put(node.target, value, node.value)
            if isinstance(node, ast.FormattedValue) and value and isinstance(node.format_spec, ast.JoinedStr) and any(isinstance(x, ast.Constant) and str(x.value)[-1:] in "dfxobeg" for x in node.format_spec.values):
                return None  # {lines:d} takes nothing but a number
            return value
        if isinstance(node, ast.Attribute):
            held = self.env.get(node.attr) if _last(node.value) == "self" else None
            value = held or self.value(node.value)
            if value and node.attr in ("name", "stem", "suffix") and isinstance(node.value, ast.Call):
                return value._replace(file_ok=True)  # Path(name).name
            field = self.server.fields.get(self.kinds.get(_last(node.value), ""), {}).get(node.attr) if value else None
            return None if field is not None and self.server.bounded(field.annotation, field.value) else value
        if isinstance(node, ast.JoinedStr):
            return self.pasted(node.values)
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left), self.value(node.right)
            value = right or left
            return value and value._replace(pasted=True) if isinstance(node.op, (ast.Add, ast.Mod, ast.Div)) else None
        if isinstance(node, ast.Subscript):
            self.value(node.slice)
            return self.value(node.value)  # COMMANDS[name] gives what the server wrote
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.BoolOp)):
            return self.any_of(node.values if isinstance(node, ast.BoolOp) else node.elts)
        if isinstance(node, ast.IfExp):
            self.value(node.test)
            return self.any_of([node.body, node.orelse])
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            for g in node.generators:
                self.put(g.target, self.value(g.iter), g.iter)
            return self.value(node.elt)
        if isinstance(node, ast.Dict):
            return self.any_of([x for x in node.values if x is not None])
        if isinstance(node, ast.Lambda):
            self.value(node.body)
            return None
        for x in ast.iter_child_nodes(node):
            if isinstance(x, ast.expr):
                self.value(x)
        return None

    def any_of(self, nodes: list[ast.AST]) -> Value | None:
        values = [v for x in nodes if (v := self.value(x))]
        return next((v for v in values if self.dangerous(v, "shell") or self.dangerous(v, "file")), values[0] if values else None)

    def pasted(self, nodes: list[ast.AST]) -> Value | None:
        value = self.any_of(nodes)
        return value and value._replace(pasted=True)

    def dangerous(self, v: Value | None, kind: str) -> bool:
        return v is not None and (not v.command_ok and v.origin not in self.command_ok if kind != "file" else not v.file_ok and v.origin not in self.file_ok)

    def tell(self, node: ast.AST, kind: str, v: Value | None) -> None:
        if v is not None and self.dangerous(v, kind):
            self.server.risks.append(Risk(node.lineno, node.col_offset, kind, v.origin, not v.pasted))

    def call(self, node: ast.Call) -> Value | None:
        name, owner = _last(node.func), _owner(node.func)
        base = self.value(node.func.value) if isinstance(node.func, ast.Attribute) else None
        args = [self.value(a) for a in node.args]
        named = {k.arg: self.value(k.value) for k in node.keywords}
        given = next((v for v in [*args, *named.values()] if v), None)
        self.starts(node, name, owner, args, named)
        if base and (name in _OPENS_ITSELF or name == "open"):
            self.tell(node, "file", base)
        elif node.args and args[0] and owner in _OPENS_GIVEN.get(name, ("-",)):
            self.tell(node, "file", args[0])
        if name in _LOOKS_AT:
            for v in (base, given):
                if v:
                    self.command_ok.add(v.origin)
                    self.file_ok.add(v.origin)
        if name in _STAYS_INSIDE and (base or given):
            self.file_ok.add((base or given).origin)
        if name == "startswith" and base and (base.pasted or not all(isinstance(a, ast.Constant) for a in node.args)):
            self.file_ok.add(base.origin)
        # the server's own functions are read; of others the name has to tell
        own = self.server.functions.get(name, []) if not isinstance(node.func, ast.Subscript) else []
        targets = own if len(own) == 1 or own and not isinstance(node.func, ast.Attribute) else []
        for held in self.tables.get(name, ()) if not own else ():
            targets += self.server.functions.get(held, [])
        if isinstance(node.func, ast.Subscript):
            targets = [f for held in self.server.tables.get(_last(node.func.value), ()) for f in self.server.functions.get(held, [])]
        if targets and (given or base):
            return self.enter(targets, node, args, named)
        if given and not targets and name not in _NO_CHECKERS and any(w in name.lower() for w in CHECKERS):
            for v in [*args, *named.values()]:
                if v:
                    self.command_ok.add(v.origin)
                    self.file_ok.add(v.origin)
            return None
        value = base or given if name not in ("get", "pop") else base  # COMMANDS.get(name) gives what the server wrote
        if value is None or name in _NUMBER_OR_QUOTED:
            return value._replace(command_ok=True) if value and name in ("quote", "shellescape") else None
        if name in _ONE_NAME:
            return value._replace(file_ok=True, command_ok=value.command_ok or name == "secure_filename")
        if name in ("join", "joinpath", "format", "dumps", "Path", "PurePath", "with_name") and (len(node.args) > 1 or name not in ("Path", "PurePath")):
            return (given or base)._replace(pasted=True)
        return value if name in _PASSES else None

    def starts(self, node: ast.Call, name: str, owner: str, args: list, named: dict) -> None:
        """A command for a shell: its text, or the item behind `bash -c`."""
        first = args[0] if args else named.get("args") or named.get("cmd") or named.get("command")
        said = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("args", "cmd", "command")), None)
        if name in ("eval", "exec") and not owner:
            self.tell(node, "code", first)
        elif name in ("execute", "executescript", "raw", "query", "sql") and _A_DATABASE.search(owner):
            self.tell(node, "sql", first)
        elif owner in ("os", "posix") and name in ("system", "popen") or name in ("getoutput", "getstatusoutput", "create_subprocess_shell", "exec_command") or name in ("system", "popen") and not owner:
            self.tell(node, "shell", first)
        elif owner == "subprocess" or name in ("Popen", "check_output", "check_call") or name == "run_process" or name in ("create_subprocess_exec", "run", "call") and isinstance(said, (ast.List, ast.Constant)):
            if any(k.arg == "shell" and not (isinstance(k.value, ast.Constant) and not k.value.value) for k in node.keywords) or name == "run_process" and first and not isinstance(said, (ast.List, ast.Tuple)):
                self.tell(node, "shell", first)
            else:
                items = said.elts if isinstance(said, (ast.List, ast.Tuple)) else node.args
                words = [x.value if isinstance(x, ast.Constant) and isinstance(x.value, str) else None for x in items]
                # [self.shell, "-c", line]: whatever the program is, it runs what follows
                if words and (words[0] and words[0].replace("\\", "/").rsplit("/", 1)[-1].lower() in SHELLS or not words[0] and len(words) > 2 and (words[1] or "").lower() in ("-c", "-lc", "/c", "-command")):
                    at = next((n for n, w in enumerate(words) if w and w.lower() in RUNS_TEXT), None)
                    if at is not None and at + 1 < len(items):
                        self.tell(node, "shell", self.value(items[at + 1]))

    def enter(self, targets: list, node: ast.Call, args: list, named: dict) -> Value | None:
        gives = None
        for f in targets[:20]:
            names = [a.arg for a in [*f.args.posonlyargs, *f.args.args]]
            if names[:1] in (["self"], ["cls"]):
                names = names[1:]
            env = {n: v for n, v in zip(names, args, strict=False) if v} | {n: v for n, v in named.items() if n and v}
            env = {n: v for n, v in env.items() if not self.server.bounded(next((a.annotation for a in [*f.args.args, *f.args.kwonlyargs] if a.arg == n), None))}
            key = (id(f), frozenset(env.items()), frozenset(self.command_ok), frozenset(self.file_ok))
            if not env or self.deep > 6:
                continue
            if key not in self.server.known:
                self.server.known[key] = None, frozenset(), frozenset()  # a function that calls itself
                kinds = {a.arg: _last(a.annotation) for a in f.args.args if a.annotation is not None}
                run = _Run(self.server, env, kinds, set(self.command_ok), set(self.file_ok), self.deep + 1)
                run.body(f.body)
                self.server.known[key] = run.gives, frozenset(run.command_ok), frozenset(run.file_ok)
            value, command_ok, file_ok = self.server.known[key]
            if len(targets) == 1:
                self.command_ok |= command_ok
                self.file_ok |= file_ok
            gives = gives or value
        return gives


def risks(text: str, asks: frozenset[str] = GIVEN_TO_A_MODEL) -> list[Risk] | None:
    """Where a tool's parameter ends in a shell command or a file name. None when the text is no Python this interpreter can read."""
    tree = parse(deobfuscate(text, "server.py"))
    if tree is None:
        return None
    try:
        return _Server(tree, asks).judge()
    except RecursionError:
        return None
