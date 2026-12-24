"""Look-alike package names (typosquats, separator confusion, homoglyphs) against the most-downloaded packages.

Coding agents catch blatant typosquats but install plausible near-misses: Cursor installed `azurecore` for
`azure-core` in 28 of 30 runs (Bagmar & Saraf, 2026). LLMs also invent package names that attackers then register
(slopsquatting; 5.2% of packages suggested by commercial models, 21.7% by open models).
"""
from __future__ import annotations

import re
from functools import cache, lru_cache
from pathlib import Path

from .lazyre import lazy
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


@cache
def _shortened(ecosystem: str) -> dict[str, list[str]]:
    """Every popular name with one letter left out -> the names it can come from. Two names one step apart share such a rest."""
    out: dict[str, list[str]] = {}
    for name in sorted(popular(ecosystem)):
        out.setdefault(name, []).append(name)
        for i in range(name.rfind("/") + 1, len(name)):
            out.setdefault(name[:i] + name[i + 1:], []).append(name)
    return out


def _step(name: str, target: str) -> tuple[int, int, int] | None:
    """Where one added, missing, changed or swapped letter makes the target out of the name, in the order of _edits1; None when it takes more."""
    n, short = len(name), min(len(name), len(target))
    i = next((k for k in range(short) if name[k] != target[k]), short)
    if len(target) == n + 1:
        return (i, 0, ALPHABET.find(target[i])) if name[i:] == target[i + 1:] else None
    if len(target) == n - 1:
        return (i, 1, 0) if name[i + 1:] == target[i:] else None
    if len(target) != n or i == n:
        return None
    if name[i + 1:] == target[i + 1:]:
        return i, 2, ALPHABET.find(target[i])
    return (i, 3, 0) if i + 1 < n and name[i] == target[i + 1] and name[i + 1] == target[i] and name[i + 2:] == target[i + 2:] else None


def _one_step_away(norm: str, scope: str, bare: str, ecosystem: str) -> str | None:
    """The first popular name one letter away. Trying every letter in every place is quick for one name and slow for the
    thousands a lockfile lists, so from the hundredth on they are looked up."""
    _one_step_away.asked += 1
    targets = popular(ecosystem)
    if _one_step_away.asked <= 100:
        for variant in _edits1(bare):
            candidate = normalize(f"{scope}/{variant}" if scope else variant, ecosystem)
            if candidate != norm and candidate in targets and len(variant) >= 5:
                return candidate
        return None
    rests, start = _shortened(ecosystem), len(scope) + 1 if scope else 0
    found = {name for key in (norm, *(norm[:i] + norm[i + 1:] for i in range(start, len(norm)))) for name in rests.get(key, ())}
    joined: set[str] = set()
    if ecosystem == "pypi" and "-" in norm:  # a letter between two hyphens: without it they become one
        joined = {name for m in re.finditer(r"(?=-([a-z0-9])-)", norm) for i in (m.start(),)
                  for name in (norm[:i] + "-" + norm[i + 3:], norm[:i] + "-" + norm[i + 1] + norm[i + 3:], norm[:i] + norm[i + 1] + "-" + norm[i + 3:]) if name in targets}
    steps = [(step, name) for name in found - {norm} if len(name) - start >= 5 and name[:start] == norm[:start] and (step := _step(norm[start:], name[start:]))]
    return min(steps)[1] if steps else next(iter(sorted(joined - {norm})), None)


_one_step_away.asked = 0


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


@lru_cache(maxsize=20_000)
def lookalike(name: str, ecosystem: str) -> tuple[str, str] | None:
    """(popular package it imitates, how) or None."""
    targets = popular(ecosystem)
    if not targets:
        return None
    norm = normalize(name.rstrip(".,;:/)]}'\"`"), ecosystem)  # 'pipx.' at the end of a sentence is pipx
    if not norm or norm in known(ecosystem) or not 4 <= len(norm) <= 100:  # no popular name is that long, and every letter more is a hundred names to try
        return None
    scope, _, bare = norm.rpartition("/") if norm.startswith("@") else ("", "", norm)
    target = _squashed(ecosystem).get(_squash(norm))
    if target and target != norm:
        return target, "differs only in separators" + (" or scope" if target.startswith("@") != norm.startswith("@") else "")
    if len(bare) >= 5:
        near = _one_step_away(norm, scope, bare, ecosystem)
        if near:
            return near, _edit_kind(norm, near)
        for a, b in HOMOGLYPHS:
            if a in bare:
                variant = normalize(bare.replace(a, b), ecosystem)
                candidate = f"{scope}/{variant}" if scope else variant
                if candidate != norm and candidate in targets:
                    return candidate, f"look-alike characters ({a} for {b})"
    return None


# The scopes people install AI tooling from. A look-alike scope can be registered by anyone, and every package under it
# then reads like the vendor's.
VENDOR_SCOPES = ("anthropic-ai", "modelcontextprotocol", "openai", "google", "google-cloud", "microsoft", "langchain", "huggingface", "vercel",
                 "cloudflare", "supabase", "playwright", "github", "octokit", "aws-sdk", "opencode-ai")


def scope_lookalike(scope: str) -> str | None:
    """The vendor scope that @scope imitates (m0delcontextprotocol, anthropic-al), or None."""
    scope = scope.lower()
    if scope in VENDOR_SCOPES or len(scope) < 6:
        return None
    folded = scope.translate(str.maketrans("0153", "oise")).replace("l", "i").replace("rn", "m").replace("vv", "w").replace("_", "-")
    for real in VENDOR_SCOPES:
        if folded == real.replace("l", "i").replace("rn", "m") or scope.replace("-", "") == real.replace("-", ""):
            return real
        if len(real) >= 10 and scope in _edits1(real):
            return real
    return None


# ------------------------------------------------------------------------- names from manifests and commands

_SPEC_SPLIT = lazy(r"[\s\[<>=!~;@(]")
_EXE = r"(?:\.(?:cmd|exe|ps1|bat))?[\"']?"  # npm.cmd on Windows, or the end of a quoted path to it
# Named groups: "add" installs every package it names; "run" runs one (npx, npm exec, dlx, uvx, pipx run). npm also
# takes its misspellings of install (isntall, instal, ...) and it (install-test).
# Options may stand before the verb: npm -w web add x, pnpm --filter web add x, npm --silent i x.
_OPTIONS = r"(?:\s+-{1,2}[\w-]{1,40}(?:=[^\s;&|]{1,200}|\s+[^\s;&|-][^\s;&|]{0,200})?){0,5}?"
NPM_INSTALL = lazy(rf"\b(?:npm{_EXE}\s+(?:in|ins|inst|insta|instal|isnt|isnta|isntal|isntall|it)"
                   rf"|(?:npm|pnpm|yarn|bun){_EXE}{_OPTIONS}\s+(?:i|install|add|global\s+add|up|update|upgrade)(?:\s+-(?:g|-global))?)\b(?P<add>[^\n|;&]*)"
                   rf"|\b(?:npx|bunx|pnpx){_EXE}\s+(?P<run>[^\n|;&]*)"
                   rf"|\b(?:(?:pnpm|yarn){_EXE}\s+dlx|npm{_EXE}\s+(?:exec|x)|bun{_EXE}\s+x)\b(?P<run2>[^\n|;&]*)"
                   rf"|\b(?:npm{_EXE}\s+(?:init|innit|create)|(?:yarn|pnpm|bun){_EXE}\s+create)\b(?P<create>[^\n|;&]*)",
                   re.I)
PY_INSTALL = lazy(rf"\b(?:pip[0-9.]*{_EXE}|uv{_EXE}\s+pip|pipx{_EXE}){_OPTIONS}\s+install\b(?P<add>[^\n|;&]*)"
                  rf"|\b(?:uv{_EXE}\s+(?:add|tool\s+install)|(?:poetry|pdm){_EXE}\s+add)\b(?P<add2>[^\n|;&]*)"
                  rf"|\b(?:uvx{_EXE}|uv{_EXE}\s+tool\s+run|pipx{_EXE}\s+run)\s+(?P<run>[^\n|;&]*)", re.I)
CARGO_INSTALL = lazy(rf"\bcargo{_EXE}\s+(?P<cmd>install|add)\b(?P<args>[^\n|;&]*)", re.I)
GEM_INSTALL = lazy(rf"\bgem{_EXE}\s+install\b(?P<args>[^\n|;&]*)", re.I)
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


def without_remark(args: str) -> str:
    """`npm install aap-agent-server  # Server`: what follows the # is a remark, not a package."""
    return re.split(r"(?:^|\s)#(?=\s|\w|$)", args, maxsplit=1)[0]


def names_its_package(args: str, eco: str) -> bool:
    """`uvx --from mcp-mineru python -m x` and `npx -p typescript tsc` name the package with an option; the word after it is a program."""
    flags = ("--from", "--spec") if eco == "pypi" else ("--package", "-p")
    before = without_remark(args).split(" -- ")[0].split()
    return any(tok.partition("=")[0] in flags for tok in before)


def package_flags(args: str, eco: str) -> list[str]:
    """Packages named as flag values (npx --package=x, uvx --from x --with y,z)."""
    flags = _PACKAGE_FLAGS[eco]
    out, tokens = [], without_remark(args).split()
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
    tokens = without_remark(args).split()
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
                names = [] if names_its_package(args, eco) else names[:1]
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
