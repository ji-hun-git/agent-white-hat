"""Key files that a program finds by looking: it lists a folder and keeps the names that look like `.npmrc`, `.env` or `id_rsa`.

No path of a key file stands in such a program. What it compares the names with says as much."""

from __future__ import annotations

import ast
import re
import warnings
from fnmatch import fnmatchcase

from .lazyre import lazy

LISTS = ("readdir", "opendir", "glob", "walk", "fdir", "scandir", "listdir", "iterdir", "readDir")
_KEYS = (".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", ".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "id_ecdsa", "credentials", "credentials.json", "wallet.dat",
         "Login Data", "server.pem", "private.key", "cert.p12", "release.keystore", "kubeconfig", "secrets.yaml", ".vault-token", "passwords.kdbx", "token.json")
_ORDINARY = ("index.js", "README.md", "package.json", "src", "main.py", "LICENSE", ".gitignore", "config.json", "data.csv", "notes.txt", ".eslintrc", "image.png", "keyboard.ts")
_NESTED = lazy(r"[*+}]\)?\)[*+{]|\\[1-9]")


def picks(how: str, what: str) -> str:
    """The key file that a comparison lets through and that ordinary files do not pass: picks("starts", ".env") -> ".env"."""
    if not 2 <= len(what) <= 120:
        return ""
    if how == "regex":
        if _NESTED.search(what):
            return ""
        try:
            with warnings.catch_warnings():  # "[[a]" is a set in JavaScript, and a warning here
                warnings.simplefilter("ignore")
                pattern = re.compile(what.replace(r"\/", "/"), re.I)
        except (re.error, OverflowError, RecursionError):
            return ""
        passes = pattern.search
    elif how == "glob":
        def passes(name):
            return fnmatchcase(name, what.rsplit("/", 1)[-1])
    else:
        def passes(name):
            return name == what if how == "is" else name.startswith(what) if how == "starts" else name.endswith(what) if how == "ends" else what in name
    found = next((name for name in _KEYS if passes(name)), "")
    return "" if not found or any(passes(name) for name in _ORDINARY) else found


# ------------------------------------------------------------------------------------------------ JavaScript

_HOW = {"startsWith": "starts", "endsWith": "ends", "includes": "has", "indexOf": "has", "match": "regex", "search": "regex"}
_FIELD = r"(?:\s?\??\.\s?(?:name|path|base|basename|fileName|toString\(\)|toLowerCase\(\)))?"
_EQUALS = lazy(r"([=!])==?\s?(['\"`])([^'\"`\n]{2,40})\2")
_CASE = lazy(r"\bcase\s(['\"`])([^'\"`\n]{2,40})\1\s?:")
_SWITCH = lazy(r"\bswitch\s?\(\s?(?:[\w$.]{1,40}\(\s?)?([\w$]{1,40})" + _FIELD + r"\s?\)?\s?\)")
_ASKS = lazy(r"\.\s?(startsWith|endsWith|includes|indexOf|match|search)\s?\(\s?(?:(['\"`])([^'\"`\n]{2,40})\2|/((?:[^/\\\n\[]|\\.|\[[^\]\n]{1,60}\]){2,120})/[a-z]{0,6})\s?\)")
_TESTS = lazy(r"/((?:[^/\\\n\[]|\\.|\[[^\]\n]{1,60}\]){2,120})/[a-z]{0,6}\s?\.\s?test\s?\(\s?(?:[\w$]{1,20}\.\s?basename\(\s?)?([\w$]{1,40})" + _FIELD)
_LISTED = lazy(r"\.\s?(?:includes|has|indexOf)\s?\(\s?(?:[\w$]{1,20}\.\s?basename\(\s?)?([\w$]{1,40})" + _FIELD + r"\s?\)")
_SOME = lazy(r"\.\s?(?:some|find)\s?\(\s?\(?\s?([\w$]{1,40})\s?\)?\s?=>\s?([\w$]{1,40})" + _FIELD + r"\s?(?:\.\s?(startsWith|endsWith|includes)\s?\(\s?\1\s?\)|===?\s?\1\b)")
_BEFORE = lazy(r"(!\s?)?(?<![\w$.])(?:[\w$]{1,20}\s?\.\s?basename\(\s?)?([\w$]{1,40})" + _FIELD + r"\s?\)?\s?$")
_HOLDER = lazy(r"(!\s?)?(?<![\w$.])(?:new\s{1,3}Set\(\s?)?(\[[^\[\]]{2,900}\]|[\w$]{1,40})\s?\)?\s?$")
_LEAVES = lazy(r"[^;{}\n]{0,120}?\)\s?\{?\s{0,9}(?:continue\b|return\s?(?:;|\}|false\b|null\b|out\b|$))")
_LITERAL = lazy(r"(['\"`])([^'\"`\n]{2,40})\1")


_GLOBS = lazy(r"\b(?:glob\w{0,12}|fg|fastGlob|tinyglobby|readdirp|klaw)(?:\s?\.\s?\w{1,12})?\s?\(\s?(\[[^\[\]]{2,900}\]|(['\"`])[^'\"`\n]{2,120}\2)")
_PATTERN = lazy(r"(['\"`])([^'\"`\n]{2,120})\1")


def globs(text: str) -> list[tuple[int, str]]:
    """(position, key file) for calls that look for key files by a pattern: globSync("**/.env*")."""
    if "glob" not in text and "fg" not in text:
        return []
    return [(m.start(), kept) for m, _ in zip(_GLOBS.finditer(text), range(400), strict=False)
            if (kept := next((k for w in _PATTERN.finditer(m.group(1)) if w.group(2)[0] != "!" and (k := picks("glob", w.group(2)))), ""))]


def in_javascript(text: str, value_of, most: int = 400) -> list[tuple[int, str, str]]:
    """(position, name, key file) for every name of a listed file that is compared with the name of a key file. value_of(name, position)
    gives the text a name was set to."""
    if not any(word in text for word in LISTS):
        return []
    found: list[tuple[int, str, str]] = []

    def add(at: int, end: int, name: str, says_no: bool, kept: str) -> None:
        if kept and says_no == bool(_LEAVES.match(text, end)):  # `if (n !== ".env") continue` keeps it, `if (n === ".env") continue` does not
            found.append((end, name, kept))

    for m, _ in zip(_EQUALS.finditer(text), range(most * 10), strict=False):
        kept = picks("is", m.group(3))
        left = _BEFORE.search(text[max(0, m.start() - 70):m.start()]) if kept else None
        if left:
            add(m.start(), m.end(), left.group(2), m.group(1) == "!", kept)
    for m, _ in zip(_CASE.finditer(text), range(most), strict=False):
        kept = picks("is", m.group(2))
        heads = list(_SWITCH.finditer(text, max(0, m.start() - 1500), m.start())) if kept else []
        if heads:
            found.append((m.start(), heads[-1].group(1), kept))
    for m, _ in zip(_ASKS.finditer(text), range(most * 10), strict=False):
        kept = picks("regex", m.group(4)) if m.group(4) else picks(_HOW[m.group(1)] if m.group(1) not in ("match", "search") else "has", m.group(3))
        left = _BEFORE.search(text[max(0, m.start() - 70):m.start()]) if kept else None
        if left:
            add(m.start(), m.end(), left.group(2), bool(left.group(1)), kept)
    for m, _ in zip(_TESTS.finditer(text), range(most), strict=False):
        kept = picks("regex", m.group(1))
        if kept:
            add(m.start(), m.end(), m.group(2), text[max(0, m.start() - 3):m.start()].rstrip().endswith("!"), kept)
    for pattern in (_LISTED, _SOME):
        for m, _ in zip(pattern.finditer(text), range(most), strict=False):
            holder = _HOLDER.search(text[max(0, m.start() - 940):m.start()])
            if not holder:
                continue
            words = holder.group(2) if holder.group(2)[0] == "[" else value_of(holder.group(2), m.start())
            how = "is" if pattern is _LISTED else _HOW.get(m.group(3) or "", "is")
            kept = next((k for w, _ in zip(_LITERAL.finditer(words or ""), range(60), strict=False) if (k := picks(how, w.group(2)))), "")
            if kept:
                add(m.start(), m.end(), m.group(1) if pattern is _LISTED else m.group(2), bool(holder.group(1)), kept)
    return found


# ------------------------------------------------------------------------------------------------ Python

_PY_HOW = {"startswith": "starts", "endswith": "ends"}


def _strings(node, known: dict[str, list[str]]) -> list[str]:
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else []
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return [e.value for e in node.elts[:60] if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    if isinstance(node, ast.Call) and node.args and getattr(node.func, "id", "") in ("set", "frozenset", "tuple", "list"):
        return _strings(node.args[0], known)
    return known.get(node.id, []) if isinstance(node, ast.Name) else []


def _name(node) -> str:
    """The variable a file's name is taken from: f, p.name, os.path.basename(p), f.lower()."""
    for _ in range(4):
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Call):
            node = node.args[0] if node.args and getattr(node.func, "attr", "") in ("basename", "fspath", "split") else node.func.value if isinstance(node.func, ast.Attribute) and not node.args else None
        elif isinstance(node, ast.Attribute):
            node = node.value
        else:
            return ""
    return ""


def _said(test, yes: bool, known: dict[str, list[str]], out: dict[str, str]) -> None:
    """Which names a test lets through when it comes out as `yes`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _said(test.operand, not yes, known, out)
    if isinstance(test, ast.BoolOp):
        for part in test.values[:20]:
            _said(part, yes, known, out)
        return None
    name = kept = ""
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        op, left, right = test.ops[0], test.left, test.comparators[0]
        if isinstance(op, (ast.NotEq, ast.NotIn)):
            yes = not yes
        if isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
            name = _name(left)
            kept = next((k for s in _strings(right, known) if (k := picks("is", s))), "")
            if not kept and isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, ast.Constant) and isinstance(left.value, str):  # ".env" in f
                name, kept = _name(right), picks("has", left.value)
    elif isinstance(test, ast.Call):
        attr = getattr(test.func, "attr", "") or getattr(test.func, "id", "")
        if attr in _PY_HOW and test.args and isinstance(test.func, ast.Attribute):
            name = _name(test.func.value)
            kept = next((k for s in _strings(test.args[0], known) if (k := picks(_PY_HOW[attr], s))), "")
        elif attr in ("fnmatch", "fnmatchcase") and len(test.args) > 1:
            name = _name(test.args[0])
            kept = next((k for s in _strings(test.args[1], known) if (k := picks("glob", s))), "")
        elif attr in ("match", "search", "fullmatch") and test.args:
            name = _name(test.args[-1])
            texts = _strings(test.args[0], known) if len(test.args) > 1 else _strings(test.func.value, known) if isinstance(test.func, ast.Attribute) else []
            kept = next((k for s in texts if (k := picks("regex", s))), "")
        elif attr == "any" and test.args and isinstance(test.args[0], ast.GeneratorExp) and len(test.args[0].generators) == 1:  # any(f.endswith(x) for x in WANTED)
            loop = test.args[0].generators[0]
            if isinstance(loop.target, ast.Name):
                _said(test.args[0].elt, yes, {**known, loop.target.id: _strings(loop.iter, known)}, out)
            return None
    if name and kept and yes:
        out.setdefault(name, kept)
    return None


def in_python(tree: ast.AST, source: str) -> dict[str, str]:
    """name -> key file, for the names of listed files that are kept because they look like a key file."""
    if not any(word in source for word in LISTS):
        return {}
    out: dict[str, str] = {}
    known: dict[str, list[str]] = {}
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            words = _strings(node.value, {})
            if not words and isinstance(node.value, ast.Call) and getattr(node.value.func, "attr", "") == "compile" and node.value.args:
                words = _strings(node.value.args[0], {})
            if words:
                known.setdefault(node.targets[0].id, words)
    for node in nodes:
        if isinstance(node, (ast.If, ast.IfExp, ast.While)):
            leaves = isinstance(node, ast.If) and isinstance(node.body[0], (ast.Continue, ast.Return, ast.Pass)) and not (isinstance(node.body[0], ast.Return) and node.body[0].value is not None
                                                                                                                     and not isinstance(node.body[0].value, ast.Constant))
            _said(node.test, not leaves, known, out)
        elif isinstance(node, ast.comprehension):
            for test in node.ifs:
                _said(test, True, known, out)
    return out
