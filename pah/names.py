"""Look-alike package names (typosquats, separator confusion, homoglyphs) against the most-downloaded packages.

Coding agents catch blatant typosquats but install plausible near-misses: Cursor installed `azurecore` for
`azure-core` in 28 of 30 runs (Bagmar & Saraf, 2026). LLMs also invent package names that attackers then register
(slopsquatting; 5.2% of packages suggested by commercial models, 21.7% by open models).
"""
from __future__ import annotations

import re
from functools import cache
from pathlib import Path

from .model import rule

R_LOOKALIKE = rule(
    "PAH-P007", "Package name looks like a popular package",
    "One character or one separator away from a popular package is how typosquats and slopsquats catch people and "
    "agents; agents install plausible near-misses (azurecore for azure-core) almost every time.",
    "Check the exact name on the registry. Install the popular package if that is what you meant.",
    attack=("T1195.002",), owasp=("LLM03", "ASI04"),
    refs=("https://arxiv.org/abs/2607.15143",
          "https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen"))

DATA = Path(__file__).with_name("data")
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-_."
HOMOGLYPHS = (("rn", "m"), ("m", "rn"), ("vv", "w"), ("w", "vv"), ("cl", "d"), ("0", "o"), ("o", "0"), ("1", "l"),
              ("l", "1"), ("i", "l"), ("l", "i"), ("5", "s"), ("s", "5"))


def _names(path: Path) -> frozenset[str]:
    if not path.exists():
        return frozenset()
    return frozenset(line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                     if line.strip() and not line.startswith("#"))


@cache
def popular(ecosystem: str) -> frozenset[str]:
    """The most-downloaded packages: the names squatters imitate."""
    return _names(DATA / f"popular-{ecosystem}.txt")


@cache
def known(ecosystem: str) -> frozenset[str]:
    """A wider list of established packages. A name on it is real and widely used, so it is not reported as a
    look-alike even when it is one character away from a more popular name (stylus and stylis, eclint and eslint)."""
    return popular(ecosystem) | _names(DATA / f"known-{ecosystem}.txt")


def normalize(name: str, ecosystem: str) -> str:
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if ecosystem == "pypi" else name


def _squash(name: str) -> str:
    """The name with scope marks and separators removed: @types/node, types-node and typesnode all become typesnode."""
    return re.sub(r"[@/._-]", "", name)


@cache
def _squashed(ecosystem: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in sorted(popular(ecosystem)):
        out.setdefault(_squash(name), name)
    return out


def _edits1(word: str):
    for i in range(len(word) + 1):
        for c in ALPHABET:
            yield word[:i] + c + word[i:]
        if i < len(word):
            yield word[:i] + word[i + 1:]
            for c in ALPHABET:
                if c != word[i]:
                    yield word[:i] + c + word[i + 1:]
        if i < len(word) - 1:
            yield word[:i] + word[i + 1] + word[i] + word[i + 2:]


def _edit_kind(name: str, target: str) -> str:
    if len(name) == len(target) - 1:
        return "one character missing"
    if len(name) == len(target) + 1:
        return "one character added"
    diffs = [i for i, (a, b) in enumerate(zip(name, target, strict=True)) if a != b]
    if len(diffs) == 2 and diffs[1] == diffs[0] + 1 and name[diffs[0]] == target[diffs[1]] and name[diffs[1]] == target[diffs[0]]:
        return "two characters swapped"
    return "one character changed"


# Separator and scope confusion, homoglyphs, a dropped or swapped letter: how typosquats are made. An added or changed
# character is just as often a different, legitimate package (npm-run-all2, stylus), so it counts for less.
STRONG = ("differs only in separators", "look-alike characters", "one character missing", "two characters swapped")


def lookalike_severity(how: str, where: str) -> str:
    """where: manifest (a declared dependency), command (an install an agent or hook runs), auto-doc (instructions
    agents load on their own) or doc (a README)."""
    strong = how.startswith(STRONG)
    # A README a person reads is "low": the guard checks the name again when an agent actually runs the install.
    return {"manifest": ("medium", "low"), "command": ("high", "medium"), "auto-doc": ("high", "medium"),
            "doc": ("low", "low")}[where][0 if strong else 1]


def lookalike(name: str, ecosystem: str) -> tuple[str, str] | None:
    """(popular package it imitates, how) or None."""
    targets = popular(ecosystem)
    if not targets:
        return None
    norm = normalize(name.rstrip(".,;:/)]}'\"`"), ecosystem)  # 'pipx.' at the end of a sentence is pipx
    if not norm or norm in known(ecosystem) or len(norm) < 4:
        return None
    scope, _, bare = norm.rpartition("/") if norm.startswith("@") else ("", "", norm)
    target = _squashed(ecosystem).get(_squash(norm))
    if target and target != norm:
        return target, "differs only in separators" + (" or scope" if target.startswith("@") != norm.startswith("@") else "")
    if len(bare) >= 5:
        for variant in _edits1(bare):
            candidate = f"{scope}/{variant}" if scope else variant
            candidate = normalize(candidate, ecosystem)
            if candidate != norm and candidate in targets and len(variant) >= 5:
                return candidate, _edit_kind(norm, candidate)
        for a, b in HOMOGLYPHS:
            if a in bare:
                variant = normalize(bare.replace(a, b), ecosystem)
                candidate = f"{scope}/{variant}" if scope else variant
                if candidate != norm and candidate in targets:
                    return candidate, f"look-alike characters ({a} for {b})"
    return None


# ------------------------------------------------------------------------- names from manifests and commands

_SPEC_SPLIT = re.compile(r"[\s\[<>=!~;@(]")
_EXE = r"(?:\.(?:cmd|exe|ps1|bat))?[\"']?"  # npm.cmd on Windows, or the end of a quoted path to it
# Named groups: "add" installs every package it names; "run" runs one (npx, npm exec, dlx, uvx, pipx run). npm also
# takes its misspellings of install (isntall, instal, ...) and it (install-test).
NPM_INSTALL = re.compile(rf"\b(?:npm{_EXE}\s+(?:in|ins|inst|insta|instal|isnt|isnta|isntal|isntall|it)"
                         rf"|(?:npm|pnpm|yarn|bun){_EXE}\s+(?:i|install|add|global\s+add))\b(?P<add>[^\n|;&]*)"
                         rf"|\b(?:npx|bunx|pnpx){_EXE}\s+(?P<run>[^\n|;&]*)"
                         rf"|\b(?:(?:pnpm|yarn){_EXE}\s+dlx|npm{_EXE}\s+(?:exec|x)|bun{_EXE}\s+x)\b(?P<run2>[^\n|;&]*)"
                         rf"|\b(?:npm{_EXE}\s+(?:init|innit|create)|(?:yarn|pnpm|bun){_EXE}\s+create)\b(?P<create>[^\n|;&]*)",
                         re.I)
PY_INSTALL = re.compile(rf"\b(?:pip[0-9.]*{_EXE}|uv{_EXE}\s+pip|pipx{_EXE})\s+install\b(?P<add>[^\n|;&]*)"
                        rf"|\b(?:uv{_EXE}\s+(?:add|tool\s+install)|(?:poetry|pdm){_EXE}\s+add)\b(?P<add2>[^\n|;&]*)"
                        rf"|\b(?:uvx{_EXE}|uv{_EXE}\s+tool\s+run|pipx{_EXE}\s+run)\s+(?P<run>[^\n|;&]*)", re.I)
CARGO_INSTALL = re.compile(rf"\bcargo{_EXE}\s+(?P<cmd>install|add)\b(?P<args>[^\n|;&]*)", re.I)
GEM_INSTALL = re.compile(rf"\bgem{_EXE}\s+install\b(?P<args>[^\n|;&]*)", re.I)
# flags whose value names a package to install as well: npx -p, uvx --from and --with, pipx --spec
_PACKAGE_FLAGS = {"npm": ("--package", "-p"), "pypi": ("--from", "--with", "--spec")}


def install_args(m: re.Match) -> tuple[str, str]:
    """(the arguments, what the command does with the packages it names): "add" installs every one, "run" runs the
    first (the rest are its arguments), "create" runs the first one's initializer."""
    for key, value in m.groupdict().items():
        if value is not None:
            return value, key.rstrip("0123456789")
    return "", "add"


def initializer(name: str) -> str | None:
    """The package npm init, npm create, yarn create, pnpm create and bun create run: foo runs create-foo, @usr/foo
    runs @usr/create-foo and @usr runs @usr/create. None for a template folder or a GitHub repository (user/repo)."""
    if name.startswith("@"):
        scope, _, rest = name.partition("/")
        return f"{scope}/create" + (f"-{rest}" if rest else "")
    return None if "/" in name else f"create-{name}"


def package_flags(args: str, eco: str) -> list[str]:
    """Packages named as flag values (npx --package=x, uvx --from x --with y,z)."""
    flags = _PACKAGE_FLAGS[eco]
    out, tokens = [], args.split()
    for i, tok in enumerate(tokens):
        flag, eq, value = tok.partition("=")
        if flag in flags:
            value = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
            out += [v for v in value.strip("\"'`").split(",") if v]
    return out
_FLAGS_WITH_VALUE = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-f",
                     "--find-links", "--trusted-host", "--registry", "--prefix", "-t", "--target", "-e", "--editable",
                     "--python", "-p", "--package", "--from", "--with", "--cache", "--tag", "--workspace", "-w",
                     "--filter", "--dir", "-C", "--index", "--default-index", "--group", "--extra"}


def _names_from_args(args: str, npm: bool) -> list[str]:
    names = []
    tokens = args.split()
    skip = False
    for tok in tokens:
        tok = tok.strip("\"'`,")
        if skip:
            skip = False
            continue
        if not tok or tok in ("&&", "||"):
            break
        if tok.startswith("-"):
            if tok in _FLAGS_WITH_VALUE:
                skip = True
            continue
        if re.match(r"(?:https?:|git\+|file:|\.|/|~|[A-Za-z]:\\)", tok) or tok.endswith((".tgz", ".whl", ".txt", ".tar.gz")):
            continue
        if npm:
            base = tok[1:].split("@")[0] if tok.startswith("@") else tok.split("@")[0]
            name = ("@" + base) if tok.startswith("@") else base
        else:
            name = _SPEC_SPLIT.split(tok)[0]
        if re.fullmatch(r"@?[A-Za-z0-9][\w.\-/]*", name or ""):
            names.append(name)
    return names


def names_in_command(command: str) -> list[tuple[str, str]]:
    """(ecosystem, package name) for packages a command would install or run."""
    out = []
    for rx, eco in ((NPM_INSTALL, "npm"), (PY_INSTALL, "pypi")):
        for m in rx.finditer(command):
            args, kind = install_args(m)
            names = _names_from_args(args, npm=eco == "npm")
            if kind != "add":  # npx, dlx, uvx and npm init run one package; the rest are its arguments
                names = names[:1]
            if kind == "create":
                names = [n for n in map(initializer, names) if n]
            if kind == "run" or eco == "pypi":  # uv tool install x --with y installs y too
                names += _names_from_args(" ".join(package_flags(args, eco)), npm=eco == "npm")
            out += [(eco, n) for n in names]
    return out


def requirement_names(text: str) -> list[tuple[int, str]]:
    """(line, name) from a requirements file."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line or line.startswith((".", "/")):
            continue
        name = _SPEC_SPLIT.split(line)[0].strip()
        if re.fullmatch(r"[A-Za-z0-9][\w.\-]*", name):
            out.append((i, name))
    return out
