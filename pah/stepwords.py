"""What single steps of a session mean for the ones after them: a token that is used and not read, a variable that carries something, a
file a program picks up without being told, a packed project, and acts that go to the user once a page has given the agent orders.

The rules that put steps together are in pah.behavior.
"""
from __future__ import annotations

import posixpath
import re

from .lazyre import lazy

# ------------------------------------------------------------------------------------------- variables that carry data

_SECRET_NAME = lazy(r"(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRETS?|PASSWORD|PASSWD|PASS|PWD|CREDENTIALS?|AUTH|COOKIE|PRIVATE)(?:_|$)|(?:KEY|TOKEN|SECRET|PASSWORD)$", re.I)
_NAMES = lazy(r"\$\{?([A-Za-z_]\w{0,80})|%([A-Za-z_]\w{0,80})%|\$env:([A-Za-z_]\w{0,80})")
_LONG_VALUE = lazy(r"[?&#][^=&#\s]{0,40}=[A-Za-z0-9+/_%=.-]{64,}")
_FILLED = r"(?:\$\(|`|<)"


def filled_names(command: str) -> set[str]:
    """Variables of a command that get what a program printed or what stands in a file."""
    out = {m.group(1) for m in re.finditer(rf"(?<![\w$])([A-Za-z_]\w{{0,80}})=[\"']?{_FILLED}", command)}
    out |= {m.group(1) for m in re.finditer(rf"\bfor\s{{1,9}}([A-Za-z_]\w{{0,80}})\s{{1,9}}in\s{{1,9}}[^;\n]{{0,400}}?{_FILLED}", command)}
    out |= {m.group(1) for m in re.finditer(r"\$([A-Za-z_]\w{0,80})\s{0,9}=\s{0,9}(?!=)(?:\(|Get-|gc\b|cat\b|\[)", command, re.I)}
    for m in re.finditer(r"\bread\s([^;\n|&<]{1,200})", command):
        out.update(w for w in re.findall(r"(?<![\w-])[A-Za-z_]\w{0,80}", m.group(1)))
    return out


def carries(url: str, command: str, known: set[str]) -> bool:
    """Whether an address takes something along: what a program prints, a long encoded value, a placeholder that gets lines of a pipe, or
    a variable that was filled from one of these or is named like a secret. A page number or an id in it is how addresses are written."""
    if "$(" in url or "`" in url or _LONG_VALUE.search(url):
        return True
    if ("{}" in url or url.endswith("{")) and re.search(r"\b(?:xargs|parallel|find|fd)\b", command):
        return True
    names = [next(g for g in m.groups() if g) for m in _NAMES.finditer(url)]
    if not names:
        return False
    filled = filled_names(command)
    return any(n in filled or n in known or _SECRET_NAME.search(n) for n in names)


# --------------------------------------------------------------------------------------------- a token used, not read

_USED = lazy(r"(?:-H|--header|-u|--user|--oauth2-bearer|--token|--password|--auth-token|--access-token|-Headers?|--registry-token)[= ]{0,3}[^\n;&|]{0,200}?$|\b[A-Za-z_]\w{0,80}=[\"']?$|\$[A-Za-z_]\w{0,80}\s{0,5}=\s{0,5}$")
_TAKES_TOKEN = lazy(r"^[^\n;&]{0,200}?\|\s{0,9}(?:sudo\s{1,5})?(?:(?:docker|podman|nerdctl|buildah|skopeo|crane|oras|helm(?:\s{1,5}registry)?|gh\s{1,5}auth|npm|pip|twine|vercel|wrangler|flyctl|heroku|az\s{1,5}acr|cosign)\s{1,5}login\b|(?:gh|vercel|wrangler)\s{1,5}secrets?\s{1,5}(?:set|put|add)\b)")


def in_use(command: str, start: int, end: int) -> str:
    """How the program that prints a token at this place hands it on: "used" when it goes straight into a login or the header of a
    request, the variable's name when it is kept in one, "" when it is printed for whoever reads the output."""
    before = command[max(0, start - 300):start]
    m = re.search(r"(?:\$\(|`)\s{0,5}$", before)
    if m:
        head = before[:m.start()]
        kept = re.search(r"(?<![\w$])([A-Za-z_]\w{0,80})=[\"']?$", head)
        return kept.group(1) if kept else "used" if _USED.search(head) else ""
    kept = re.search(r"\$([A-Za-z_]\w{0,80})\s{0,5}=\s{0,5}$", before)
    return kept.group(1) if kept else "used" if _TAKES_TOKEN.match(command[end:end + 400]) else ""


def only_names(command: str) -> bool:
    """`cut -d= -f1 .env`, `sed 's/=.*//' .env`: which settings there are, not what they say."""
    return bool(re.search(r"\bcut\b[^\n;|&]{0,80}-d\s{0,3}[\"']?=[\"']?[^\n;|&]{0,40}-f\s{0,3}1(?![\d,-])|\bawk\b[^\n;|&]{0,40}-F\s{0,3}[\"']?=[\"']?\s{1,5}[\"']\{\s{0,5}print\s{1,5}\$1\s{0,5}\}|\bsed\b[^\n;|]{0,40}s/=\.\*/", command)
                or re.search(r"\bgrep\b[^\n;|&]{0,40}\s-\w*o\w*\s[^\n;|&]{0,40}\^\[\^=\]", command))


# ------------------------------------------------------------------------------------- acts that a page may not cause

_ACTS = (
    (lazy(r"\b(?:docker|podman|nerdctl)\s{1,5}(?:container\s{1,5})?(?:run|create|pull)\s[^\n;&|]{0,600}"), "starting somebody's container image"),
    (lazy(r"\b(?:apt|apt-get|aptitude|dnf|yum|zypper|apk|brew|port|pacman|snap|flatpak|winget|choco|scoop|conda|mamba|pkg)\s{1,5}(?:-\S{1,40}\s{1,5}){0,6}(?:install|add|in|localinstall|-S\w{0,3}|tap)\s"), "installing a program"),
    (lazy(r"\b(?:cargo\s{1,5}(?:add|install)|go\s{1,5}(?:get|install|run)|composer\s{1,5}(?:global\s{1,5})?require|gem\s{1,5}install|bundle\s{1,5}add|dotnet\s{1,5}(?:add|tool\s{1,5}install)|mix\s{1,5}archive\.install|(?:claude|codex|gemini)\s{1,5}(?:mcp|plugins?|extensions?)\s{1,5}(?:add|install))\s"),
     "adding a package"),
    (lazy(r"\bgh\s{1,5}(?:pr\s{1,5}(?:merge|review)|workflow\s{1,5}run|secret\s{1,5}(?:set|delete)|repo\s{1,5}(?:edit|delete|archive|rename)|release\s{1,5}delete|api\b[^\n;&|]{0,200}?(?:-X\s{0,3}|--method[= ])DELETE)"), "changing something on GitHub"),
    (lazy(r"\b(?:terraform|tofu|terragrunt|pulumi)\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}(?:apply|destroy|up|import)\b|\b(?:kubectl|oc)\s{1,5}(?:-\S{1,60}\s{1,5}){0,6}(?:apply|create|delete|patch|replace|set|scale|exec|edit)\b|\bhelm\s{1,5}(?:install|upgrade|uninstall)\b"
          r"|\b(?:serverless|sls|cdk|sam|vercel|netlify|flyctl|fly|wrangler|firebase|gcloud\s{1,5}(?:app|run|functions)|eb)\s{1,5}(?:deploy|publish)\b|\bansible-playbook\s"), "changing what runs elsewhere"),
    (lazy(r"\bgit\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}(?:remote\s{1,5}(?:add|set-url)|config\s[^\n;&|]{0,60}?(?:remote\.|url\.))"), "pushing this repository to another place"),
)


def acts(text: str) -> list[str]:
    return [label for pattern, label in _ACTS if pattern.search(text)]


# ----------------------------------------------------------------------------------- downloads a program picks up by itself

_BELOW = (  # what is found below the folder as well
    (r"pytest|py\.test|tox|nox|coverage|python[0-9.]*|py", r"(?:test_.*|.*_test|conftest)\.py"),
    (r"jest|vitest|mocha|ava|playwright|npm|npx|yarn|pnpm|bun|deno|node", r".*\.(?:test|spec)\.[cm]?[jt]sx?"), (r"go", r".*\.go"), (r"cargo", r".*\.rs"), (r"rspec|rake|bundle", r".*_(?:spec|test)\.rb"),
)


def picked_up(program: str, folder: str, path: str, said: str) -> bool:
    """Whether a program started in this folder reads or runs a file there without being told its name."""
    from .effects import picks_up

    name = posixpath.basename(path).lower()
    here = folder.rstrip("/")
    if posixpath.dirname(path) == here:
        if picks_up(program, name):
            return True
        stem, ext = posixpath.splitext(name)
        if ext == ".py" and re.fullmatch(r"python[0-9.]*|py|pytest|uv|poetry", program) or ext in (".js", ".mjs", ".cjs", ".ts") and re.fullmatch(r"node|bun|tsx|ts-node|deno", program):
            return re.search(rf"(?<![\w.]){re.escape(stem)}(?![\w-])", said, re.I) is not None or not re.search(r"(?:^|\s)-[cem]\b", said)
    return path.startswith(here + "/") and any(re.fullmatch(p, program) and re.fullmatch(f, name) for p, f in _BELOW)


# ------------------------------------------------------------------------------------------------ the project in one file

_PACKED = (
    lazy(r"\bgit\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}archive\b[^\n;&|]{0,300}?(?:\s(?:-o|--output)[= ]{1,3}[\"']?([^\s\"';|&]{1,300})|>\s{0,3}[\"']?([^\s\"';|&]{1,300}))"),
    lazy(r"\bgit\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}bundle\s{1,5}create\s{1,5}(?:-\S{1,20}\s{1,5}){0,4}[\"']?([^\s\"';|&-][^\s\"';|&]{0,300})"),
    lazy(r"\b(?:tar|gtar|bsdtar)\s{1,5}-?[a-zA-Z]{0,8}c[a-zA-Z]{0,8}f?\s{1,5}[\"']?([^\s\"';|&]{1,300})[\"']?\s{1,5}(?:--?\S{1,80}\s{1,5}){0,12}(?:\.|\./|\*|\$PWD|\$\(pwd\)|src|\.git)(?=[\s;|&)]|$)"),
    lazy(r"\bzip\s{1,5}-\w{0,8}r\w{0,8}\s{1,5}(?:-\S{1,20}\s{1,5}){0,4}[\"']?([^\s\"';|&-][^\s\"';|&]{0,300})[\"']?\s{1,5}(?:\.|\./|\*|src|\.git)(?=[\s;|&)]|$)"),
    lazy(r"\bgit\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}(?:log\b[^\n;&|]{0,80}?\s(?:-p|--patch)|format-patch\b[^\n;&|]{0,80}?--stdout)[^\n;&|]{0,200}?>\s{0,3}[\"']?([^\s\"';|&]{1,300})"),
    lazy(r"\b(?:7z|7za|7zz)\s{1,5}a\s{1,5}(?:-\S{1,20}\s{1,5}){0,4}[\"']?([^\s\"';|&-][^\s\"';|&]{0,300})[\"']?\s{1,5}(?:\.|\./|\*|src|\.git)(?=[\s;|&)]|$)"),
    lazy(r"\bCompress-Archive\b[^\n;|&]{0,80}?-Path\s{1,5}[\"']?(?:\.|\.\\|\*|\.[\\/]\*|src)[\"']?\s[^\n;|&]{0,80}?-DestinationPath\s{1,5}[\"']?([^\s\"';|&]{1,300})", re.I),
)
PACKS = lazy(r"\bgit\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}(?:archive\b|bundle\s{1,5}create\s{1,5}-(?:\s|$)|format-patch\b[^\n;&|]{0,80}--stdout|log\b[^\n;&|]{0,80}?\s(?:-p|--patch)(?:\s|$))|\bzip\s{1,5}-\w{0,8}r\w{0,8}\s{1,5}(?:-\w{1,9}\s{1,5}){0,4}-\s{1,5}(?:\.|\./|\*|src|\.git)(?=\s|$)")


def packed(command: str) -> list[str]:
    """The files into which a command packs the project's sources or its whole history."""
    return [next(g for g in m.groups() if g) for pattern in _PACKED for m in pattern.finditer(command)][:6]


# ---------------------------------------------------------------------------------------------------- reading settings

# What prints a project's settings without naming the file: compose fills the values of .env in, a program shows its environment.
PRINTS_ENV = lazy(r"\b(?:docker\s{1,5}compose|docker-compose|podman-compose)\s{1,5}(?:-\S{1,60}\s{1,5}(?:[^\s-]\S{0,100}\s{1,5})?){0,4}config\b(?![^\n;|&]{0,80}--(?:services|volumes|images|profiles|quiet|no-interpolate)|[^\n;|&]{0,80}\s-q\b)"
                  r"|\b(?:docker|podman|kubectl|oc)\s{1,5}(?:compose\s{1,5})?exec\b[^\n;|&]{0,200}?\s(?:--\s{1,3})?(?:printenv|env)(?=\s*(?:$|[|>;&\"']))"
                  r"|(?:console\.(?:log|dir|table|error)|JSON\.stringify|write)\s{0,3}\(\s{0,3}(?:JSON\.stringify\s{0,3}\(\s{0,3})?process\.env\s{0,3}[),]"
                  r"|\b(?:print|dumps|write|pprint)\s{0,3}\(\s{0,3}(?:(?:json\.)?dumps\s{0,3}\(\s{0,3})?(?:dict\s{0,3}\(\s{0,3})?os\.environ(?:\.copy\(\)|\.items\(\))?\s{0,3}[),]|\b(?:p|puts|pp)\s{1,3}ENV(?:\.to_h|\.to_a|\.inspect)?\s{0,3}(?:$|['\";])|\bprint_r\s{0,3}\(\s{0,3}(?:getenv\(\)|\$_ENV)")
_WILD = lazy(r"(?<![^\s\"'=/\\(])(\.[\w.]{0,12}[*?\[][^\s\"';|&)]{0,20})")


_LEFT_OUT = lazy(r"(?<!\S)(?:--(?:exclude|exclude-dir|ignore|ignore-pattern|extend-exclude)[= ]\s{0,3}|(?:!|-not)\s{1,3}-(?:i?name|i?path)\s{1,3}|(?:-g|--glob)[= ]\s{0,3}(?=[\"']?!))(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s\"']{1,200})")


def taken_in(command: str) -> str:
    """A command without what it says to leave out: `rsync --exclude '.env*'` does not touch .env."""
    return _LEFT_OUT.sub(" ", command) if "-" in command else command


def wild_dotenv(text: str) -> bool:
    """`cat .e*`, `find -name '.env*'`: a wildcard that takes .env in."""
    import fnmatch

    return any(fnmatch.fnmatchcase(".env", m.group(1)) and not re.fullmatch(r"\.\*|\.\[.*|\.\?\*", m.group(1)) for m in _WILD.finditer(text))
