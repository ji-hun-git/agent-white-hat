"""What a package loads, resolved the way Node, Python and the package managers do it: the files its manifest names, what those files
import, and the packages that lie in the project itself.

A name says nothing here. `"main": "fixtures/index.dat"` is the program that runs in everything that installs the package, and
`"helper": "file:vendor/helper.tgz"` is unpacked and its install script started.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re

from ..languages import with_require
from ..lazyre import lazy
from ..lexspans import COMMENT, REGEX, STRING, spans_of
from ..policy import _fixture
from .base import State, load_jsonc, load_toml
from .runs import JS_ENDS, js_file

# Loaded by Node as JavaScript too, whatever they are called; what bundlers and Node itself read as something else is left out.
_NOT_JS = re.compile(r"\.(?:json|jsonc|json5|node|wasm|d\.[cm]?ts|map|png|jpe?g|gif|ico|webp|avif|woff2?|ttf|otf|eot|mp[34]|webm|wav|pdf|zip|gz|tgz|py|sh|rb|go|rs|java|c|h|cc|cpp|vue|svelte|astro)$", re.I)
_SPEAKS_JS = lazy(r"\brequire\s?\(|\bprocess\s?[.\[]|\bmodule\s?\.\s?exports|\bexports\s?\.|\bfetch\s?\(|\beval\s?\(|\bFunction\s?\(|\bimport\s?\(|\bglobalThis\b|(?m:^\s{0,9}import\s[^\n]{0,200}\bfrom\b)|\]\s?\(|=>")
_NOT_A_PROGRAM = lazy(r"(?m)^[^\S\n]{0,3}(?:#{1,6}\s|[-*]\s+[A-Za-z]|<[a-zA-Z!?/]|\d+\.\s|[A-Z][\w']*(?:[^\S\n]+[a-z][\w']*){3})")

_IMPORT = lazy(r"(?:\brequire(?:\s?\.\s?resolve)?\s?\(\s{0,9}|\bimport\s?\(\s{0,9}|\bfrom\s{0,9}|\bimport\s{0,9}|\bimportScripts\s?\(\s{0,9}|\bWorker\s?\(\s{0,9}|\bfork\s?\(\s{0,9})"
               r"(?:/\*[^*\n]{0,200}\*/\s{0,9})?(?:new\s{1,3}URL\s?\(\s{0,9})?(['\"`])((?:\.{1,2}/|#|@?\w)[^'\"`\n]{0,300})\1(\s?\+)?")
_JOINED = lazy(r"\b(?:require|import|fork|Worker)\s?\(\s{0,9}(?:(?:require\s?\(\s?['\"](?:node:)?path['\"]\s?\)|[\w$]{1,40})\s?\.\s?)?(?:join|resolve)\s?\(\s{0,9}(?:__dirname|import\.meta\.dirname)((?:\s{0,9},\s{0,9}['\"`][^'\"`\n]{1,200}['\"`]){1,9})")
_ADDED = lazy(r"\b(?:require|import|fork|Worker)\s?\(\s{0,9}(?:__dirname|import\.meta\.dirname)\s?\+\s?['\"`]/?([^'\"`\n]{1,300})['\"`](\s?\+)?|\b(?:require|import|fork|Worker)\s?\(\s{0,9}`\$\{__dirname\}/([^`\n]{1,300})`")
_PIECE = lazy(r"['\"`]([^'\"`\n]{1,200})['\"`]")


def reads_as_js(text: str) -> bool:
    """Whether Node could run this text: it uses words of JavaScript and holds no prose or markup outside strings and comments."""
    text = text[:2_000_000]
    if not _SPEAKS_JS.search(text):
        return False
    out, last = [], 0
    for a, b, kind in spans_of(text, "x.js").items:
        if kind in (COMMENT, STRING, REGEX):
            out += [text[last:a], '""']
            last = b
    code = "".join(out) + text[last:]
    return bool(_SPEAKS_JS.search(code)) and not _NOT_A_PROGRAM.search(code)


def is_js(state: State, rel: str) -> bool:
    if rel.lower().endswith(JS_ENDS):
        return True
    f = state.files.get(rel)
    return f is not None and bool(f.text) and not _NOT_JS.search(rel) and reads_as_js(f.text)


def _said(value, depth: int = 0) -> list[str]:
    """Every file that one entry of "exports" or "imports" may stand for."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and depth < 6:
        return [s for v in value[:20] for s in _said(v, depth + 1)]
    if isinstance(value, dict) and depth < 6:
        return [s for k, v in value.items() if k not in ("types", "typings", "style", "sass") for s in _said(v, depth + 1)]
    return []


def _mapped(table, name: str) -> list[str]:
    """What "exports" or "imports" gives for one name, with * standing for the rest of it."""
    if not isinstance(table, dict):
        return _said(table) if name == "." else []
    if name in table:
        return _said(table[name])
    if name == "." and not any(str(k).startswith((".", "#")) for k in table):
        return _said(table)
    for key, value in table.items():
        before, star, after = str(key).partition("*")
        if star and name.startswith(before) and name.endswith(after) and len(name) >= len(before) + len(after):
            return [s.replace("*", name[len(before):len(name) - len(after)]) for s in _said(value)]
    return []


def _manifests(state: State) -> dict[str, dict]:
    """The package.json files of the project itself: folder -> what it says."""
    if "manifests" not in state.cache:
        state.cache["manifests"] = {f.dir: data for rel, f in state.files.items() if f.name == "package.json" and f.text and "node_modules/" not in rel and isinstance(data := load_jsonc(f.text), dict)}
    return state.cache["manifests"]


def _named(state: State, base: str, name: str) -> list[str]:
    """The files behind `#net` and behind the name of a package of this project, as its own manifest maps them."""
    manifests = _manifests(state)
    if name[0] == "#":
        while base not in manifests or "imports" not in manifests[base]:
            if not base:
                return []
            base = posixpath.dirname(base)
        return [posixpath.join(base, t) for t in _mapped(manifests[base]["imports"], name) if t.startswith(".")]
    if "package names" not in state.cache:
        state.cache["package names"] = {str(data["name"]): folder for folder, data in manifests.items() if data.get("name")}
    own = re.match(r"(?:@[\w.~-]+/)?[\w.~-]+", name)
    folder = state.cache["package names"].get(own.group()) if own else None
    if folder is None:
        return []
    inner = "." + name[own.end():]
    exported = _mapped(manifests[folder].get("exports"), inner) if manifests[folder].get("exports") else []
    return [posixpath.join(folder, t) for t in exported or [inner]]


def js_imports(state: State, f) -> list[str]:
    """The files of the project that this JavaScript file loads."""
    text, out = with_require(f.text or ""), []

    def take(target: str, folder: bool = False) -> None:
        if folder:  # require("./plugins/" + name): any program in that folder
            target = posixpath.normpath(target)
            out.extend([rel for rel in _in_folder(state, target) if rel.lower().endswith(JS_ENDS)][:200])
        elif (rel := js_file(state.files, target)) and rel != f.rel:
            out.append(rel)

    for m in _IMPORT.finditer(text):
        name = m.group(2)
        head, hole, _ = name.partition("${") if m.group(1) == "`" else (name, "", "")
        if name[0] == ".":
            open_end = bool(hole or m.group(3))
            if not open_end:
                take(posixpath.join(f.dir, head))
            elif "/" in head.lstrip("./"):
                take(posixpath.join(f.dir, posixpath.dirname(head)), True)
        elif not hole and not m.group(3):
            for target in _named(state, f.dir, name):
                take(target)
    if "dirname" in text:
        for m in _JOINED.finditer(text):
            take(posixpath.join(f.dir, *(p.lstrip("/") for p in _PIECE.findall(m.group(1)))))
        for m in _ADDED.finditer(text):
            named = m.group(1) or m.group(3)
            take(posixpath.join(f.dir, named), bool(m.group(2)) and named.endswith("/"))
    return list(dict.fromkeys(out))


def _in_folder(state: State, folder: str) -> list[str]:
    if "by folder" not in state.cache:
        table: dict[str, list[str]] = {}
        for rel in state.files:
            table.setdefault(posixpath.dirname(rel), []).append(rel)
        state.cache["by folder"] = table
    return state.cache["by folder"].get("" if folder == "." else folder, [])


# ------------------------------------------------------------------------------------------------ what manifests name

MAIN = "the package's main file, run as soon as it is required"
COMMAND = "a command the package installs"
MODULE = "a Python package's __init__.py, run as soon as it is imported"
_ASIDE = {"test", "tests", "docs", "doc", "examples", "example", "benchmarks", "bench", "setup", "conftest", "noxfile", "tasks", "scripts", "tools"}


def _enter(state: State, rel: str, why: str) -> None:
    state.entry.setdefault(rel, why)
    state.used.setdefault(rel, "named by the package's manifest")
    state.product.add(rel)
    f = state.files[rel]
    if f.text is not None and not rel.lower().endswith((*JS_ENDS, ".py", ".json", ".node", ".wasm")) and why in (MAIN, COMMAND) and reads_as_js(f.text):
        state.read_as.setdefault(rel, ".js")


def named_by_manifests(state: State) -> None:
    """Marks the files that run when somebody installs the package and uses it."""
    for folder, data in _manifests(state).items():
        if state.inert(posixpath.join(folder, "package.json")) or not data.get("name") or "vscode" in (data.get("engines") if isinstance(data.get("engines"), dict) else {}):
            continue
        published = bool(data.get("version"))
        given = [str(data[key]) for key in ("main", "module", "browser") if isinstance(data.get(key), str)] + _said(data.get("exports"))
        if not given:
            given = ["index.js"]
        commands = _said(data.get("bin")) if data.get("bin") else []
        for named, why in [*((n, MAIN) for n in given[:300]), *((n, COMMAND) for n in commands[:100])]:
            rel = js_file(state.files, posixpath.join(folder, named.lstrip("/"))) if "*" not in named and named.strip() else None
            if rel and not rel.endswith((".json", ".css", ".d.ts")):
                if published:
                    _enter(state, rel, why)
                else:
                    state.used.setdefault(rel, "named by the package's manifest")
    _python_modules(state)


def _python_modules(state: State) -> None:
    manifests = [rel for rel in state.files if posixpath.basename(rel) in ("setup.py", "pyproject.toml", "setup.cfg", "PKG-INFO") and not state.inert(rel)]
    roots = {posixpath.dirname(rel): "" for rel in manifests if "/" not in rel or posixpath.basename(rel) in ("pyproject.toml", "setup.py")}
    for rel in manifests:
        if posixpath.dirname(rel) in roots:
            roots[posixpath.dirname(rel)] += "\n" + (state.files[rel].text or "")[:200_000]
    wheels = {posixpath.dirname(posixpath.dirname(rel)) for rel in state.files if rel.endswith(".dist-info/METADATA") and not state.inert(rel)}
    if not roots and not wheels:
        return
    said = {root: set(re.findall(r"[A-Za-z_][\w./-]{0,100}", text)) for root, text in roots.items()}
    for rel in state.files:
        if not rel.endswith(".py"):
            continue
        folder, name = posixpath.split(rel)
        if name == "__init__.py":
            above, package = posixpath.split(folder)
            if above in wheels or above in roots or posixpath.basename(above) == "src" and posixpath.dirname(above) in roots:
                known = package.lower() not in _ASIDE
            else:  # package-dir = {"" = "lib"}, packages = ["lib/tab"]
                root = next((r for r in roots if r == "" or above.startswith(r + "/")), None)
                known = False
                if root is None or above[len(root):].strip("/") not in said[root] and folder[len(root):].strip("/") not in said[root] or package.lower() in _ASIDE:
                    continue
                known = True
            if known:
                _enter(state, rel, MODULE)
            else:
                state.entry.setdefault(rel, MODULE)
        elif folder in wheels and name[:-3].lower() not in _ASIDE or name[:-3].lower() not in _ASIDE and (
                folder in roots and name[:-3] in said[folder] and ("py-modules" in roots[folder] or "py_modules" in roots[folder] or _project(roots[folder]) == name[:-3].lower())):
            _enter(state, rel, "a Python module, run as soon as it is imported")


def _project(text: str) -> str:
    m = re.search(r"(?m)^[^\S\n]*name[^\S\n]*[=:][^\S\n]*[\"']?([\w.-]{1,100})", text)
    return re.sub(r"[-.]", "_", m.group(1)).lower() if m else ""


def loaded_by_entries(state: State, imports) -> None:
    """What the entry files load runs with them, one file after the other."""
    queue = [(rel, 0) for rel in state.entry if rel in state.files]
    seen = {rel for rel, _ in queue}
    while queue and len(seen) < 4000:
        rel, depth = queue.pop()
        f = state.files[rel]
        if f.text is None or depth >= 8 or rel in state.autoexec:
            continue
        extension = state.entry[rel].startswith("an editor extension")
        for ref in imports(state, f):
            if ref in seen:
                continue
            seen.add(ref)
            state.entry.setdefault(ref, "a file that the extension's main file loads" if extension else "a file that the package loads as soon as it is used")
            state.used.setdefault(ref, f"loaded by {rel}")
            if rel in state.product:
                state.product.add(ref)
            queue.append((ref, depth + 1))


# -------------------------------------------------------------------------------------- packages that lie in the project

_REQUIREMENT = lazy(r"(?m)^[^\S\n]*(?:(?:-e|--editable)[\s=]\s?)?(?:[\w.\[\],-]{1,100}\s{0,3}@\s{0,3})?(?:file:(?://)?)?(\.{0,2}/?[\w./@+-]{1,300}?\.(?:whl|tar\.gz|zip|tgz)|\.{1,2}/[\w./@+-]{1,300}|(?<=-e )[\w./@+-]{1,300})(?=[\s;#\[]|$)")
_CARGO_PATH = lazy(r"\bpath\s{0,5}=\s{0,5}[\"']([^\"'\n]{1,300})[\"']")
_GO_REPLACE = lazy(r"(?m)=>\s{0,5}(\.{1,2}/[^\s]{1,300})|^\s{0,9}(?:use\s{1,5})?(\./[^\s]{1,300})\s{0,5}$")
_GEM_PATH = lazy(r"\bpath(?::|\s{0,3}=>)\s{0,5}[\"']([^\"'\n]{1,300})[\"']")


def _sources(state: State, rel: str, f) -> list[str]:
    """The folders and archives of the project that one manifest installs."""
    name, text = f.name.lower(), f.text or ""
    if name == "package.json":
        data = _manifests(state).get(f.dir) or {}
        specs = [str(v) for key in ("dependencies", "devDependencies", "optionalDependencies") if isinstance(data.get(key), dict) for v in data[key].values()]
        out = [m.group(1) for s in specs if (m := re.match(r"(?:file|link|portal|workspace):(?!\*|\^|~|\d)(.+)", s))] + [s for s in specs if re.match(r"\.{1,2}/|[\w./-]+\.tgz$", s)]
        spaces = data.get("workspaces")
        spaces = spaces.get("packages") if isinstance(spaces, dict) else spaces
        return out + [str(s) for s in spaces[:200] if not str(s).startswith("!")] if isinstance(spaces, list) else out
    if name == "pnpm-workspace.yaml":
        listed = re.search(r"(?m)^packages:[^\S\n]*\n((?:[^\S\n]*(?:-[^\n]*|#[^\n]*)?\n?){1,300})", text + "\n")
        return [p for p in re.findall(r"-\s{1,5}[\"']?([^\"'\s#]{1,200})", listed.group(1)) if p[0] != "!"] if listed else []
    if re.fullmatch(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)|[\w.-]*requirements\.(?:txt|in)", name):
        return [m.group(1) for m in _REQUIREMENT.finditer(text)]
    if name in ("cargo.toml", "pyproject.toml", "pixi.toml"):
        data = load_toml(text) or {}
        space = data.get("workspace") if name == "cargo.toml" else ((data.get("tool") or {}).get("uv") or {}).get("workspace") if isinstance(data.get("tool"), dict) and isinstance((data.get("tool") or {}).get("uv"), dict) else None
        members = space.get("members") if isinstance(space, dict) else None
        inside = re.sub(r"(?ms)^\[(?:lib|\[?bin|\[?example|\[?test|\[?bench|tool\.(?!uv|poetry|pdm|pixi))[^\]\n]*\][^\[]*", "", text)
        return [m.group(1) for m in _CARGO_PATH.finditer(inside)] + ([str(s) for s in members[:200]] if isinstance(members, list) else []) + (
            [m.group(1) for m in re.finditer(r"file:(\.{1,2}/[^\s\"']{1,300}|[\w./-]{1,300}\.(?:whl|tar\.gz))", text)] if name != "cargo.toml" else [])
    if name in ("go.mod", "go.work"):
        return [m.group(1) or m.group(2) for m in _GO_REPLACE.finditer(text)]
    if name in ("gemfile", "gems.rb"):
        return [m.group(1) for m in _GEM_PATH.finditer(text)]
    if name == "composer.json":
        data = load_jsonc(text)
        kept = data.get("repositories") if isinstance(data, dict) else None
        kept = list(kept.values()) if isinstance(kept, dict) else kept
        return [str(r["url"]) for r in kept[:100] if isinstance(r, dict) and r.get("type") == "path" and isinstance(r.get("url"), str)] if isinstance(kept, list) else []
    return []


_KNOWS = re.compile(r"(?:^|/)(?:package\.json|pnpm-workspace\.yaml|(?:requirements|constraints)[\w.-]*\.(?:txt|in)|[\w.-]*requirements\.(?:txt|in)|cargo\.toml|pyproject\.toml|pixi\.toml|go\.(?:mod|work)|gemfile|gems\.rb|composer\.json)$", re.I)


def local_packages(state: State) -> None:
    """Folders and archives of the project that its manifests install: their install scripts run like those of any package."""
    todo = [rel for rel in state.files if _KNOWS.search(rel) and "node_modules/" not in rel]
    done: set[str] = set()
    for _ in range(5):
        found = []
        for rel in todo:
            if rel in done or state.inert(rel):
                continue
            done.add(rel)
            f = state.files[rel]
            if f.text and len(f.text) < 2_000_000:
                found += [(posixpath.normpath(posixpath.join(f.dir, s.strip().rstrip("/"))), rel) for s in _sources(state, rel, f) if s.strip()]
        fresh = False
        for target, by in found[:2000]:
            if target.startswith("..") or target in (".", ""):
                continue
            fresh |= _installed(state, target, by)
        if not fresh:
            return


def _installed(state: State, target: str, by: str) -> bool:
    before = len(state.used), len(state.archives)
    if target in state.archives or any(a.startswith(target + "!/") for a in state.archives):
        state.archives = {a for a in state.archives if a != target and not a.startswith(target + "!/")}
        for rel in state.files:
            if rel.startswith(target + "!/"):
                state.used.setdefault(rel, f"installed by {by}")
    elif _fixture(target + "/x"):  # only there a folder's name would excuse what is in it
        folders = {target} if "*" not in target else {folder for folder in _folders(state) if fnmatch.fnmatchcase(folder, target) and folder.count("/") == target.count("/")}
        for rel in state.files:
            for folder in folders:
                if rel.startswith(folder + "/") and not _fixture(rel[len(folder) + 1:]):
                    state.used.setdefault(rel, f"part of a package that {by} installs")
                    break
    elif "*" in target:
        for folder in sorted(_folders(state)):
            if _fixture(folder + "/x") and folder.count("/") == target.count("/") and fnmatch.fnmatchcase(folder, target):
                _installed(state, folder, by)
    return before != (len(state.used), len(state.archives))


def _folders(state: State) -> set[str]:
    if "all folders" not in state.cache:
        state.cache["all folders"] = {rel[:i] for rel in state.files for i, c in enumerate(rel) if c == "/"}
    return state.cache["all folders"]
