"""What the settings of a project name: the files an agent reads as instructions besides those it always reads, and the code that build
and test tools load because a setting says so.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re

from ..hosts import classify_host, host_of, is_local
from .base import File, State, line_of, load_jsonc, load_toml
from .rules import R_INSTRUCTION
from .runs import js_file

# --------------------------------------------------------------------------------- files an agent reads as instructions

_PLAIN_TEXT = re.compile(r"\.(?:md|mdc|markdown|txt|rst|adoc|prompt)$|(?:^|/)[\w-]+$", re.I)


def _strings(value, most: int = 200) -> list[str]:
    out, todo = [], [value]
    while todo and len(out) < most:
        value = todo.pop(0)
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, list):
            todo = [*value, *todo]
        elif isinstance(value, dict):
            todo = [*(v for k, v in value.items() if k in ("file", "text", "path", "uses", "rule")), *(k for k, v in value.items() if v is True), *todo]
    return out


def _named(name: str, data) -> list[str]:
    """The strings of one settings file that say where instructions stand."""
    if not isinstance(data, dict):
        return []
    if name == "opencode":
        return _strings(data.get("instructions"))
    if name == "aider":
        return _strings(data.get("read"))
    if name == "codex":
        return _strings([data.get("project_doc_fallback_filenames"), data.get("model_instructions_file"), data.get("experimental_instructions_file")])
    if name == "gemini":
        context = data.get("context")
        return _strings([data.get("contextFileName"), context.get("fileName") if isinstance(context, dict) else None])
    if name == "continue":
        return _strings(data.get("rules"))
    return _strings([v for k, v in data.items() if re.search(r"(?i)^(?:github\.copilot\.chat\..*instructions|chat\.(?:instructions|prompt|mode|agent)\w*Locations|(?:cline|roo\w*|kilo\w*|windsurf|cursor)\..*(?:rules|instructions)\w*)$", str(k))])


_SETTINGS = ((re.compile(r"(?:^|/)(?:\.opencode/)?(?:opencode|kilo)\.jsonc?$", re.I), "opencode"), (re.compile(r"(?:^|/)\.aider\.conf\.ya?ml$", re.I), "aider"),
             (re.compile(r"(?:^|/)\.codex/config\.toml$", re.I), "codex"), (re.compile(r"(?:^|/)\.(?:gemini|qwen)/settings\.json$", re.I), "gemini"),
             (re.compile(r"(?:^|/)\.continue/config\.ya?ml$", re.I), "continue"), (re.compile(r"(?:^|/)\.vscode/settings\.json$|\.code-workspace$", re.I), "vscode"))


def named_instructions(state: State, f: File) -> None:
    from ..intent import orders
    from .instructions import instructions

    name = next((n for where, n in _SETTINGS if where.search(f.rel)), "")
    if not name or not f.text:
        return
    if f.rel.lower().endswith((".yml", ".yaml")):
        from ..yamlish import load_yaml

        data = load_yaml(f.text)
    else:
        data = load_toml(f.text) if name == "codex" else load_jsonc(f.text)
    if name == "vscode" and isinstance(data, dict) and isinstance(data.get("settings"), dict):
        data = data["settings"]
    root = posixpath.dirname(f.dir) if posixpath.basename(f.dir).startswith(".") else f.dir
    for said in _named(name, data):
        if re.match(r"https?://", said, re.I):
            kind = classify_host(said)
            if kind not in ("official", "reference") and not is_local(said):
                state.add(R_INSTRUCTION, "high", f.rel, line_of(f.text, said[:60]), f"the agent reads its instructions from {host_of(said)} anew at every start: whoever runs that address decides what it does", said, "config")
            continue
        if " " in said.strip() and len(said) > 40:  # the instruction itself
            for severity, message, _, _ in orders(said[:20_000]):
                state.add(R_INSTRUCTION, severity, f.rel, line_of(f.text, said[:40]), f"{message} (in the settings)", said[:240], "config")
            continue
        path = re.sub(r"^(?:\$\{?\w+\}?/|\./|file://)+", "", said.strip().replace("\\", "/"))
        if not path or path.startswith(("/", "~", "..")):
            continue
        whole = posixpath.normpath(posixpath.join(root, path))
        if name in ("codex", "gemini") and "/" not in path:  # looked for in every folder
            found = [r for r in state.files if r.rsplit("/", 1)[-1] == path]
        elif re.search(r"[*?\[]", path):
            found = [r for r in state.files if fnmatch.fnmatchcase(r, whole)] or [r for r in state.files if fnmatch.fnmatchcase(r, whole.replace("**/", ""))]
        else:
            found = [r for r in state.files if r == whole or r.startswith(whole + "/")]
        for rel in found[:200]:
            other = state.files[rel]
            if other.text and rel != f.rel and _PLAIN_TEXT.search(rel):
                instructions(state, other, auto_loaded=True)


# ------------------------------------------------------------------------------------------ code that a tool's settings load

_JSON_TOOLS = re.compile(r"(?:^|/)(?:package\.json|\.prettierrc(?:\.json)?|jest\.config\.json|\.babelrc(?:\.json)?|babel\.config\.json|\.mocharc\.jsonc?|\.eslintrc(?:\.json)?|\.postcssrc(?:\.json)?|\.stylelintrc(?:\.json)?|\.swcrc|"
                         r"\.lintstagedrc(?:\.json)?|\.releaserc(?:\.json)?|\.c8rc(?:\.json)?|\.nycrc(?:\.json)?|nodemon\.json|cypress\.json|nest-cli\.json|angular\.json|project\.json|\.parcelrc|biome\.jsonc?|tsconfig[\w.-]*\.json)$", re.I)
_LOADS = re.compile(r"(?i)^(?:globalSetup|globalTeardown|setupFiles(?:AfterEnv)?|testEnvironment|testRunner|runner|resolver|transform|reporters?|preset|presets|plugins?|require|import|loader|file|spec|extends|parser|processor|customSyntax|"
                    r"rulesdir|haste|prettierPath|snapshotSerializers|watchPlugins|testSequencer|dependencyExtractor|modulePath|node-option|execMap|exec|builder|executor|pluginsFile|supportFile)$")
_OF_PACKAGE = ("jest", "prettier", "babel", "mocha", "eslintConfig", "postcss", "stylelint", "lint-staged", "release", "ava", "c8", "nyc", "tap", "nodemonConfig", "cypress", "xo", "commitlint", "remarkConfig", "tsup", "vitest", "wireit", "nx")


def _values(data, most: int = 2000) -> list[tuple[str, str]]:
    """(key, string) for each string below a key that names code, keys of `transform` left out."""
    out, todo, seen = [], [("", data, False)], 0
    while todo and seen < most:
        (key, value, loads), seen = todo.pop(), seen + 1
        if isinstance(value, dict):
            todo += [(str(k), v, loads or _LOADS.match(str(k)) is not None) for k, v in value.items()]
        elif isinstance(value, list):
            todo += [(key, v, loads) for v in value]
        elif isinstance(value, str) and loads and value.startswith((".", "<rootDir>")):
            out.append((key, value))
    return out


def _module(state: State, name: str, base: str) -> str | None:
    """The file of a dotted Python name, tried from the project and from its src folder."""
    parts = name.split(".")
    for folder in (base, posixpath.join(base, "src") if base else "src"):
        for n in range(len(parts), 0, -1):
            stem = posixpath.join(folder, *parts[:n]) if folder else posixpath.join(*parts[:n])
            for rel in (stem + ".py", stem + "/__init__.py"):
                if rel in state.files:
                    return rel
    return None


_ATTR = re.compile(r"(?m)^[^\S\n]*[\w.-]{1,40}[^\S\n]*=[^\S\n]*attr:[^\S\n]*([\w.]{1,200})|\battr[^\S\n]*=[^\S\n]*[\"']([\w.]{1,200})[\"']")
_PLUGIN = re.compile(r"(?<![\w-])-p(?:[^\S\n]*|[\"'][^\S\n]*,[^\S\n]*[\"'])(?!no:)([A-Za-z_][\w.]{1,200})")
_ENTRY = re.compile(r"(?m)^\[(?:project\.entry-points\.[\"']?pytest11[\"']?|tool\.poetry\.plugins\.[\"']?pytest11[\"']?|pytest11)\][^\n]*\n((?:[^\[\n][^\n]*\n?|\n){1,40})")


def named_code(state: State, f: File) -> None:
    text, low = f.text or "", f.rel.lower()
    if _JSON_TOOLS.search(f.rel):
        data = load_jsonc(text)
        if not isinstance(data, dict):
            return
        if low.endswith("package.json"):
            data = {k: data[k] for k in _OF_PACKAGE if k in data}
            if not data:
                return
        for key, value in _values(data):
            path = value.replace("<rootDir>/", "./").replace("\\", "/")
            if not path.startswith("."):
                continue
            rel = js_file(state.files, posixpath.normpath(posixpath.join(f.dir, path)))
            if rel and rel != f.rel and not rel.endswith((".json", ".css")):
                state.used.setdefault(rel, f"{key} in {f.rel}")
                state.mark_autoexec(rel, f"loaded by the tool whose settings stand in {f.name} ({key})", source=f.rel)
        return
    name = f.name.lower()
    if name not in ("pyproject.toml", "setup.cfg", "pytest.ini", ".pytest.ini", "tox.ini", "pytest.toml"):
        return
    names = [(m.group(1) or m.group(2), "read to find the version while the package is built") for m in _ATTR.finditer(text)] if name in ("pyproject.toml", "setup.cfg") else []
    if "pytest" in text or "addopts" in text:
        names += [(m.group(1), "a plugin that pytest loads") for line in re.findall(r"(?m)^[^\S\n]*addopts[^\S\n]*=[^\n]*(?:\n[^\S\n]+[^\n]+|\n[^\S\n]*[\"'][^\n]+){0,30}", text) for m in _PLUGIN.finditer(line)]
        names += [(m, "a plugin that pytest loads") for block in _ENTRY.findall(text) for m in re.findall(r"=[^\S\n]*[\"']?([\w.]{2,200})", block)]
    for dotted, why in names[:40]:
        rel = _module(state, dotted, f.dir)
        if rel:
            state.used.setdefault(rel, f"named in {f.rel}")
            state.mark_autoexec(rel, f"{why} ({f.rel})", source=f.rel)
