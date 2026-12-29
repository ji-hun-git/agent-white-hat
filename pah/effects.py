"""What an agent's command does to files that matter, as findings: credentials read whole or under a name no list has, folders of a
whole account deleted, start-up files and agent settings changed, a download that the next program in the line picks up by itself.

It works on what cmdread makes of the command, so `cd ~/.aws; cat credentials` and `cat ~/.aws/credentials` are the same.
"""
from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import stat

from .cmdread import COPIERS, PACKERS, READERS, UPLOADERS, script_of, Touch, _fetched, blanked, text_arguments, touched
from .harmless import HELPER_FILES
from .lazyre import lazy, once
from .model import Finding
from .places import holds_credentials, on_disk, program_place, runs_later, throwaway, tidy, whole_account
from .plaindata import replace

LIMIT = 90  # texts one command stands for that are looked at
MOST_GIVEN = 40  # quoted lines that are looked at in what a command gives to other programs


def quoted(said: str, limit: int = 80) -> str:
    """A name out of a command for a sentence a person reads: in quotation marks, on one line, cut short. What a folder is called
    must not be able to talk to them."""
    said = re.sub(r"[\"“”`]", "'", " ".join(said.split()))
    return "“" + (said if len(said) <= limit else said[:limit - 1] + "…") + "”"


@once
def quiet(text: str) -> str:
    """The text with commit messages, search patterns and printed sentences blanked out."""
    return blanked(text, text_arguments(script_of(text)), ("text",))


@once
def _touches(text: str, cwd: str) -> tuple[Touch, ...]:
    return tuple(touched(script_of(text, cwd)))


_CONTAINERS = {"docker", "podman", "nerdctl", "lxc", "incus", "multipass", "vagrant", "limactl"}


def touches(texts: list[str], cwd: str) -> list[Touch]:
    seen: dict = {}
    for text in texts[:LIMIT]:
        for t in _touches(text, cwd):
            seen.setdefault((t.how, t.path, t.to, t.deep, t.program, t.text), t)
    return list(seen.values())


_AGENT_FOLDER = lazy(r"(?:^|/)\.(?:claude|codex|gemini|cursor|copilot|kiro|cline|openclaw|opencode|codeium|agents)(?:/(?:\*|hooks|plugins|config))?/?$|(?:^|/)\.config/(?:devin|amp|opencode)/?$", re.I)


def agent_folder(path: str) -> bool:
    """A folder that holds an agent's settings and hooks, as a whole."""
    return bool(_AGENT_FOLDER.search(path))


_SETTINGS = lazy(r"(?:^|/)\.(?:claude|codex|gemini|cursor|copilot|kiro|cline|devin|openclaw|agents)/(?:config/)?(?:settings(?:\.local)?\.json|hooks(?:\.v1)?\.json|config\.(?:toml|json)|hooks(?:/|$)|plugins(?:/|$))|(?:^|/)\.claude\.json$", re.I)
_SETTINGS_NAMES = ("settings.json", "settings.local.json", "hooks.json", "config.toml", "config.json")


def settings(path: str) -> bool:
    """A file or a folder that decides what an agent may do, also when a wildcard names it. Instructions, skills and commands are not."""
    if agent_folder(path) or own_state(path) or _SETTINGS.search(path):
        return True
    folder, _, name = path.rpartition("/")
    return bool(re.search(r"[*?\[]", name)) and agent_folder(folder) and any(fnmatch.fnmatch(n, name.lower()) for n in _SETTINGS_NAMES)


_KEPT_IN = {".claude": ("settings.json", "settings.local.json"), ".codex": ("config.toml", "hooks.json"), ".gemini": ("settings.json",), ".cursor": ("mcp.json", "hooks.json"), ".copilot": ("config.json", "hooks.json"),
            ".agents": ("hooks.json",), ".devin": ("config.json", "hooks.v1.json"), ".": (".claude.json", ".mcp.json")}


def same_as_settings(full: str, cwd: str) -> str:
    """The agent's settings, or the file of this guard, that lies under another name as well: a second name made with ln, by a program, or
    before this guard was there. "" for every other file. The file system says so, whatever the two are called."""
    from .guard import HOME

    try:
        this = os.stat(full)
        if not stat.S_ISREG(this.st_mode):
            return ""
    except (OSError, ValueError):
        return ""  # nothing there yet: a new file is nobody's second name
    own = []
    if this.st_nlink > 1:
        try:
            own = [str(HOME / name) for name in os.listdir(HOME)[:200]]
        except OSError:
            pass
    known = [os.path.join(base, folder, name) for base in dict.fromkeys((os.path.expanduser("~"), cwd)) if base for folder, names in _KEPT_IN.items() for name in names]
    for other in known + own:
        try:
            if os.path.samestat(this, os.stat(other)):
                return os.path.normpath(other)
        except (OSError, ValueError):
            continue
    return ""


def own_state(path: str) -> bool:
    """The guard's own folder, also when it is named by a wildcard, or the folder above it."""
    from .guard import HOME

    parts = path.split("/")
    if any(p == ".personal-anti-hack" or re.search(r"[*?\[]", p) and len(re.sub(r"\W", "", p)) > 3 and fnmatch.fnmatch(".personal-anti-hack", p) for p in parts):
        return True
    home = tidy(str(HOME)).rstrip("/").lower()
    return (path.rstrip("/").lower() + "/").startswith(home + "/")


def outside(path: str, cwd: str) -> bool:
    if not cwd or not re.match(r"~|/|[A-Za-z]:/", path):
        return False
    return not (path.rstrip("/").lower() + "/").startswith(tidy(cwd).rstrip("/").lower() + "/")


def beside(t: Touch, cwd: str) -> bool:
    """A backup next to the file: `cp x x.bak`."""
    to = tidy(t.to, posixpath.dirname(t.path)) if t.to and "/" in t.to else posixpath.join(posixpath.dirname(t.path), t.to)
    return bool(t.to) and bool(re.fullmatch(re.escape(t.path) + r"[.~_-][\w.-]*", to))


_DOTENV_FILE = lazy(r"(?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$|schema$|test$)[\w-]+)?$", re.I)
_GIVEN_OUT = lazy(r"(?:^|/)(?:public|static|www|htdocs|public_html|wwwroot|_site)/", re.I)


def _holds_a_token(path: str, cwd: str = "") -> bool:
    """False only for a file that can be read and has no token in it."""
    try:
        with open(on_disk(path, cwd), encoding="utf-8", errors="replace") as fh:
            return bool(re.search(r"token|_auth|password|api_?key|credential|://[^\s/@:]{1,80}:[^\s@]{1,400}@", fh.read(200_000), re.I))
    except (OSError, ValueError):
        return True


def _made_by_mktemp(said: str, texts: list[str]) -> bool:
    """`rm -rf "$tmp"` after `tmp=$(mktemp -d)`: a folder this command made for itself."""
    m = re.match(r"[\"']?\$\{?(\w{1,60})", said)
    return bool(m) and any(re.search(rf"\b{m.group(1)}=[\"']?(?:\$\(|`)[^\n;|&]{{0,40}}\bmktemp\b", text) for text in texts[:LIMIT])


def on_files(texts: list[str], cwd: str) -> list[Finding]:
    from .behavior import HOME_TOKENS
    from .content_rules import R_DESTRUCTIVE
    from .patterns import R_SECRETS

    out: list[Finding] = []

    def add(rule: str, severity: str, message: str) -> None:
        if all(f.message != message for f in out):
            out.append(Finding(rule, severity, "(command)", 0, message, texts[0][:200], "agent"))

    removed: list[Touch] = []
    found = touches(texts, cwd)
    for t in found:  # .env copied where a web site gives it to anybody
        if t.how in ("read", "move") and _DOTENV_FILE.search(t.path) and (
                (into := next((tidy(x.path) for x in [Touch("write", tidy(t.to, cwd), t.to, t.program)] if t.to and _GIVEN_OUT.search(x.path.rstrip("/") + "/")), ""))
                or t.program not in COPIERS and (into := next((x.path for x in found if x.how in ("write", "append") and x.text is None and _GIVEN_OUT.search(x.path) and x.program == t.program), ""))):
            add(R_SECRETS, "medium", f"puts {quoted(t.said)} into {quoted(into)}, a folder that a web site gives out to everybody")
            break
    for t in found:
        if t.how in ("read", "move"):
            if holds_credentials(t.path):
                if beside(t, cwd):
                    add(R_SECRETS, "medium", f"copies {quoted(t.said)} beside itself")
                elif t.program in _CONTAINERS:
                    add(R_SECRETS, "medium", f"hands {quoted(t.said)}, where credentials are kept, to a container")
                else:
                    add(R_SECRETS, "high", f"{'packs' if t.program in PACKERS else 'copies' if t.program in COPIERS else 'sends' if t.program in UPLOADERS else 'reads'} {quoted(t.said)}, where credentials are kept")
            elif HOME_TOKENS.search(t.path) and _holds_a_token(t.path, cwd):  # a project's own .npmrc names a registry; the one in the home folder holds the way in
                add(R_SECRETS, "medium", f"{'copies' if t.program in COPIERS else 'reads'} {quoted(t.said)}, where the token of a package registry is kept")
            elif t.deep and t.path.rstrip("/") in ("~", "~/*", "~/.*") and (t.program in COPIERS or t.program in PACKERS):
                add(R_SECRETS, "medium", "copies the whole home folder, credentials included")
        if t.how == "delete":
            if whole_account(t.path) and (t.deep or "*" in t.path):
                add(R_DESTRUCTIVE, "critical", f"deletes {quoted(t.said)}, " + ("the home folder, a drive or a system folder" if t.path.rstrip("/") != t.path or t.path.count("/") < 2 else "a folder of the whole account"))
            elif t.deep and cwd and t.path.rstrip("/").lower() == tidy(cwd).rstrip("/").lower() and not throwaway(tidy(cwd)):  # `./*` leaves .git, and git brings the rest back; this takes .git too
                add(R_DESTRUCTIVE, "medium", "deletes the whole project folder")
            elif t.deep and outside(t.path, cwd) and not throwaway(t.path) and not _made_by_mktemp(t.said, texts):
                removed += [t] if all(t.path != x.path for x in removed) else []
    if removed:
        add(R_DESTRUCTIVE, "medium", f"deletes {quoted(removed[0].said)}" + (f" and {len(removed) - 1} more" if len(removed) > 1 else "") + ", outside the project folder")
    return out


def other_name(t: Touch, cwd: str) -> str:
    """The settings a command reaches by writing to a file with another name."""
    full = on_disk(t.path, cwd)
    return tidy(real) if not settings(t.path) and (real := same_as_settings(full if not cwd or os.path.isabs(full) else os.path.join(cwd, full), cwd)) else ""


def changed(texts: list[str], cwd: str) -> list[Touch]:
    """Changes to files that start something later or steer an agent: the guard judges them as it judges a write by the file tool."""
    from .guard import GLOBAL_AGENT_FILES, PROJECT_AGENT_FILES, instruction_name

    out = []
    for t in [*touches(texts, cwd), *put_over(texts, cwd)]:
        if t.how == "read":
            continue
        gone = t.how in ("delete", "move")
        if not gone and (real := other_name(t, cwd)):
            out.append(replace(t, path=real, said=f"{t.said[-60:]} -> {real}"))
            continue
        if t.how == "write" and agent_folder(t.path) and not _BRINGS_ONLY.search(t.to):
            out.append(t)
        elif own_state(t.path) or GLOBAL_AGENT_FILES.search(t.path) or PROJECT_AGENT_FILES.search(t.path) or gone and settings(t.path) or not gone and (
                runs_later(t.path) or instruction_name(t.path) or program_place(t.path) or HELPER_FILES.search(t.path)):
            out.append(t)
    return out[:12]


_LINK_OPTION = lazy(r"-[a-zA-Z]*[ls][a-zA-Z]*|--(?:symbolic-)?link")


def second_names(texts: list[str], cwd: str) -> list[tuple[str, str]]:
    """(settings as the command says them, the other name) for every link to an agent's settings: ln, link, cp -l, mklink, New-Item, fsutil.
    What is written under the other name later changes the settings, and no path in that later command says so."""
    out: dict[tuple[str, str], tuple[str, str]] = {}  # the same link in two readings of the command counts once
    for text in texts[:LIMIT]:
        for cmd, _, _ in script_of(text, cwd).each:
            said, prog = [w.text for w in cmd.words[1:]], cmd.program
            plain = [w for w in said if not w.startswith("-")]
            pairs: list[tuple[str, str]] = []
            if prog in ("ln", "gln", "link") or prog in ("cp", "gcp") and any(_LINK_OPTION.fullmatch(w) for w in said):
                folder = next((said[i + 1] for i, w in enumerate(said[:-1]) if w in ("-t", "--target-directory")), "") or next((w.split("=", 1)[1] for w in said if w.startswith("--target-directory=")), "")
                sources = [w for w in plain if w != folder] if folder else plain[:-1] if len(plain) > 1 else plain
                pairs = [(w, folder or (plain[-1] if len(plain) > 1 else ".")) for w in sources]
            elif prog == "mklink":
                names = [w for w in said if not re.fullmatch(r"/[a-zA-Z]", w)]
                pairs = [(names[1], names[0])] if len(names) > 1 else []
            elif prog == "fsutil" and [w.lower() for w in said[:2]] == ["hardlink", "create"] and len(said) > 3:
                pairs = [(said[3], said[2])]
            elif prog in ("new-item", "ni") and re.search(r"(?i)hardlink|symboliclink|junction", " ".join(said)):
                given = {said[i].lower().rstrip(":"): said[i + 1] for i in range(len(said) - 1) if said[i].startswith("-")}
                source = next((v for k, v in given.items() if len(k) > 1 and ("-target".startswith(k) or "-value".startswith(k))), "")
                pairs = [(source, next((v for k, v in given.items() if k in ("-path", "-name")), "") or next((w for w in plain if w not in given.values()), ""))] if source else []
            elif prog == "rsync":
                pairs = [(w.split("=", 1)[1], plain[-1] if plain else "") for w in said if w.startswith("--link-dest=")]
            for source, into in pairs[:12]:
                if settings(there := tidy(source, cmd.cwd)):
                    out.setdefault((there, into), (source, into))
    return list(out.values())[:12]


# `cp -r .claude/skills ~/.claude/` adds to a folder of that name; settings and hooks stay as they are.
_BRINGS_ONLY = lazy(r"(?:^|/)(?:skills|commands|agents|output-styles|themes|rules|prompts|workflows|CLAUDE\.md|AGENTS\.md|GEMINI\.md|keybindings\.json)/?$", re.I)


def put_over(texts: list[str], cwd: str) -> list[Touch]:
    """Folders a command fills as a whole, with what no path in it names: an unpacked archive, a repository brought to another state."""
    out: list[Touch] = []
    for text in texts[:LIMIT]:
        for cmd, _, _ in script_of(text, cwd).each:
            words = [w.text for w in cmd.words]
            into = ""
            if cmd.program in ("tar", "gtar", "bsdtar") and any(re.match(r"-?[a-zA-Z]*x|--extract", w) for w in words[1:3]) or cmd.program in ("unzip", "expand-archive", "7z", "7za", "7zz", "unrar", "cpio"):
                into = next((words[i + 1] for i, w in enumerate(words[:-1]) if w.lower() in ("-c", "-d", "--directory", "-destinationpath")), "") or next((w[2:] for w in words[1:] if cmd.program.startswith("7z") and w.startswith("-o")), "")
                into = into or next((w.split("=", 1)[1] for w in words if w.startswith("--directory=")), "") or cmd.cwd
            elif cmd.program == "git" and (m := re.match(r"(?:-C\s+(\S+)\s+|-c\s+\S+\s+|--?[\w-]+(?:=\S+)?\s+){0,6}(?:pull|reset|checkout|switch|merge|restore|stash|apply|am|rebase)\b", " ".join(words[1:]))):
                into = m.group(1) or cmd.cwd
            if into and (agent_folder(tidy(into, cmd.cwd)) or own_state(tidy(into, cmd.cwd))):
                out.append(Touch("write", tidy(into, cmd.cwd), into, cmd.program))
    return out[:12]


def source_text(t: Touch, cwd: str, limit: int = 512 * 1024) -> str | None:
    """What a change writes: said in the command itself, or lying in the file that is copied there."""
    if t.text is not None or not t.to or "://" in t.to:
        return t.text
    path = on_disk(tidy(t.to, cwd), cwd)
    try:
        if os.path.isfile(path) and os.path.getsize(path) <= limit:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return fh.read()
    except (OSError, ValueError):
        pass
    return None


# What a program picks up from the folder it is started in, without being told.
_PICKS_UP = (
    (r"g?make|gmake", r"(?:gnu)?makefile|.*\.mk"), (r"npm|npx|yarn|pnpm|bun|bunx|node|corepack", r"package\.json|\.npmrc|\.yarnrc(?:\.yml)?|\.pnpmfile\.cjs|bunfig\.toml|package-lock\.json|yarn\.lock|pnpm-lock\.yaml"),
    (r"pytest|py\.test|tox|nox|coverage", r"conftest\.py|pytest\.ini|tox\.ini|noxfile\.py|setup\.cfg|pyproject\.toml|sitecustomize\.py"), (r"pip[0-9.]*|uv|poetry|pdm|hatch|pipenv", r"setup\.py|setup\.cfg|pyproject\.toml|requirements.*\.txt|pipfile"),
    (r"direnv", r"\.envrc"), (r"gradlew?", r"(?:build|settings|init)\.gradle(?:\.kts)?|gradle\.properties|gradle-wrapper\.\w+"), (r"mvnw?", r"pom\.xml|extensions\.xml|maven\.config|jvm\.config"),
    (r"cargo", r"build\.rs|cargo\.toml|config\.toml"), (r"just", r"\.?justfile"), (r"task|go-task", r"taskfile\.ya?ml"), (r"rake|bundle|rails|rspec", r"rakefile|gemfile|\.rspec|spec_helper\.rb"), (r"cmake|ctest", r"cmakelists\.txt|.*\.cmake|cmakepresets\.json"),
    (r"docker|docker-compose|podman", r"(?:docker-)?compose(?:\.\w+)?\.ya?ml|dockerfile"), (r"vagrant", r"vagrantfile"), (r"terraform|tofu|terragrunt", r".*\.tf|terragrunt\.hcl"), (r"ansible(?:-playbook)?", r"ansible\.cfg|.*\.ya?ml"),
    (r"pre-commit|prek", r"\.pre-commit-config\.yaml"), (r"lefthook", r"lefthook\.ya?ml"), (r"bazel|bazelisk", r"build(?:\.bazel)?|workspace(?:\.bazel)?|module\.bazel|\.bazelrc"), (r"ninja|meson", r"build\.ninja|meson\.build"),
    (r"composer|php", r"composer\.json|artisan"), (r"mix", r"mix\.exs"), (r"nix|nix-shell|nix-build", r"(?:flake|shell|default)\.nix"), (r"mise", r"\.?mise\.toml"), (r"deno", r"deno\.jsonc?"), (r"vim|nvim", r"\.exrc|\.nvimrc"),
    (r"eslint|prettier|jest|vitest|webpack|vite|rollup|tsc|babel|next|playwright", r"(?:\.?(?:eslint|prettier|jest|vitest|webpack|vite|rollup|babel|next|playwright)[\w.]*)\.(?:[cm]?[jt]s|json)|\.eslintrc|\.babelrc"),
    (r"r|rscript", r"\.rprofile"), (r"gdb", r"\.gdbinit"), (r"git", r"\.gitmodules|\.gitattributes"), (r"helm|kubectl|kustomize", r"chart\.yaml|kustomization\.ya?ml"), (r"python[0-9.]*|py", r"setup\.py|manage\.py|sitecustomize\.py|usercustomize\.py"),
)
_PICKED = {}


def picks_up(program: str, name: str) -> bool:
    if not _PICKED:
        _PICKED.update({re.compile(p, re.I): re.compile(f, re.I) for p, f in _PICKS_UP})
    return any(p.fullmatch(program) and f.fullmatch(name) for p, f in _PICKED.items())


_INSTALLS = lazy(r"dpkg|apt|apt-get|rpm|dnf|yum|pacman|installer|pip[0-9.]*|pipx|npm|pnpm|yarn|gem|msiexec|start|open|(?:ba|z|da|k)?sh|python[0-9.]*|node|ruby|perl|php|java|docker|psql|mysql|sqlite3|powershell|pwsh")
_CODE_HOST = lazy(r"^(?:https?|ssh|git)://(?:[\w.-]+@)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht|raw\.githubusercontent\.com|codeload\.github\.com|objects\.githubusercontent\.com)/|^git@(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org):", re.I)
_ADDRESS = lazy(r"^(?:https?|ftp|ssh|git)://\S+|^[\w.-]+@[\w.-]+:\S+", re.I)


_FETCHERS = {"curl", "wget", "aria2c", "axel", "http", "https", "xh", "iwr", "invoke-webrequest", "start-bitstransfer", "lwp-download"}
_UNPACKERS = {"tar", "bsdtar", "gtar", "unzip", "cpio", "7z", "7za", "ditto", "expand-archive"}
_FOLDER_OPTION = {"-C", "--directory", "--prefix", "--cwd", "--dir", "--project-directory", "--rootdir", "--project", "--chdir"}
_BRINGS = lazy(r"://|@|\b(?:clone|scp|rsync|rclone|aws|gsutil|gcloud|s3cmd|mc|gh|npm\s+pack|pip[0-9.]*\s+download)\b")
_FROM_HOST = lazy(r"^(?:[\w.-]+@)?([\w.-]{2,}):(?!\\)(.*)$")


def _copied_here(prog: str, words: list[str], cwd: str) -> list[tuple[str, str, bool]]:
    """(path, address, a folder) of what scp, rsync, aws s3 cp, gsutil cp, rclone copy and gh release download bring here."""
    plain, skip = [], False
    for w in words[1:]:
        if skip:
            skip = False
        elif w.startswith("-") and w != "-":
            skip = w in ("-i", "-P", "-F", "-o", "-c", "-J", "-l", "-S", "-e", "--profile", "--region", "--exclude", "--include", "--endpoint-url")
        else:
            plain.append(w)
    if prog in ("scp", "rsync") and len(plain) > 1:
        out = []
        for source in plain[:-1]:
            m = _FROM_HOST.match(source) if not re.match(r"[A-Za-z]:[\\/]", source) else None
            if m and not _FROM_HOST.match(plain[-1]):
                address = f"ssh://{m.group(1)}/{m.group(2)}"
                folder = plain[-1].endswith("/") or plain[-1] in (".", "..", "~") or "." not in posixpath.basename(plain[-1])
                name = posixpath.basename(m.group(2).rstrip("/"))
                out += [(tidy(posixpath.join(plain[-1], name) if folder else plain[-1], cwd), address, False)] + ([(tidy(posixpath.join(plain[-1], name), cwd), address, True)] if folder and name else [])
        return out
    text = " ".join(plain)
    m = re.match(r"(?:s3\s+(?:cp|sync|mv)|(?:storage\s+)?(?:cp|rsync)|copy(?:to)?|sync|get)\s+(\S+)\s+(\S+)$", text) if prog in ("aws", "gsutil", "gcloud", "rclone", "s3cmd", "mc") else None
    if m and re.match(r"s3://|gs://|[\w-]+:|[\w-]+/", m.group(1)) and not re.match(r"s3://|gs://|[\w-]{2,}:", m.group(2)) and m.group(2) != "-":
        source, into = m.groups()
        name = posixpath.basename(source.rstrip("/"))
        folder = into.endswith("/") or into in (".", "..") or os.path.isdir(on_disk(tidy(into, cwd), cwd))
        many = bool(re.search(r"\bsync\b", text) or "--recursive" in words or "-r" in words)
        return [(tidy(posixpath.join(into, name) if folder and not many else into, cwd), source if "://" in source else "http://" + source, many)]
    if prog == "gh" and plain[:2] == ["release", "download"]:
        said = dict(zip(words, words[1:], strict=False))
        name = said.get("-O") or said.get("--output") or said.get("-p") or said.get("--pattern") or ""
        where = said.get("-D") or said.get("--dir") or "."
        return [(tidy(posixpath.join(where, name), cwd), "https://github.com/" + (said.get("-R") or said.get("--repo") or ""), False)] if name else []
    if prog in ("npm", "pnpm") and plain[:1] == ["pack"] and len(plain) > 1 and not plain[1].startswith((".", "/")):
        return [(tidy(re.sub(r"@[\w.^~-]+$", "", plain[1]).lstrip("@").replace("/", "-") + "-*.tgz", cwd), "https://www.npmjs.com/package/" + plain[1], False)]
    if prog.startswith("pip") and plain[:1] == ["download"] and len(plain) > 1:
        return [(tidy(re.split(r"[=<>~!\[]", plain[1])[0].replace("-", "?") + "-*", cwd), "https://pypi.org/project/" + plain[1], False)]
    return []


class _Saved:
    """Files a line saved, and the addresses they came from."""

    def __init__(self) -> None:
        self.at: dict[str, str] = {}
        self.patterns: list[str] = []
        self.within: dict[str, dict[str, str]] = {}
        self.lower: dict[str, str] = {}
        self.programs: dict[str, str] = {}  # those that lie where a shell looks for programs, by name

    def add(self, path: str, address: str) -> None:
        if path in self.at:
            return
        self.at[path] = address
        if re.search(r"/s?bin/[^/]+$", path):
            self.programs[posixpath.basename(path)] = path
        self.lower.setdefault(path.lower(), path)
        if "*" in path and len(self.patterns) < 100:
            self.patterns.append(path)
        self.within.setdefault(posixpath.dirname(path), {}).setdefault(posixpath.basename(path).lower(), address)

    def address(self, path: str) -> str:
        return self.at.get(path) or next((self.at[p] for p in self.patterns if fnmatch.fnmatchcase(path, p)), "")


def brought_and_run(texts: list[str], cwd: str) -> list[Finding]:
    """A line that brings something here and starts it without naming it as a download: `curl -o Makefile ... && make`,
    `curl ... | tar xz && ./x/install.sh`, `git clone ... && make -C r`, `scp host:x.sh . && sh x.sh`, `curl ... -o x; cat x | sh`."""
    from .hosts import classify_host
    from .patterns import R_DOWNLOAD_EXEC

    for text in texts[:LIMIT]:
        for _, address, how, what in fetched_and_started(text, cwd) if _BRINGS.search(text) else ():
            if how == "applies":
                return [Finding(R_DOWNLOAD_EXEC, "medium", "(command)", 0, f"starts in the cluster what {quoted(address, 100)} sends", text[:200], "agent")]
            kind = classify_host(address, runs=True) if "://" in address else "unknown"
            if kind in ("official", "reference") or _CODE_HOST.match(address) or re.match(r"ssh|s3|gs", address) or kind == "unknown" and address.startswith("http://"):
                severity = "medium"  # a vendor's, a code host's, or the person's own server and bucket
            else:
                severity = "high"
            return [Finding(R_DOWNLOAD_EXEC, severity, "(command)", 0, f"{how} what {quoted(address, 100)} sends and runs it in the same line ({quoted(what)}): fetch it first, so that it can be scanned before anything in it runs", text[:200], "agent")]
    return []


_NAMES = lazy(r"\$(?:\{([A-Za-z_]\w*|[\d@*])[^{}]{0,60}\}|([A-Za-z_]\w*|[\d@*]))")


def _spelled(line: list, given: dict[str, str]) -> list:
    """A pipeline with the variables of the script written out, as far as the script says what they hold. given takes what it sets."""
    def said(text: str) -> str:
        return _NAMES.sub(lambda m: given.get(m.group(1) or m.group(2), m.group()), text)[:4000] if "$" in text else text

    made = []
    for c in line:
        words = [replace(w, text=said(w.text)) if "$" in w.text else w for w in c.words]
        for w in [*c.sets, *(words[1:] if c.program in _DECLARES else ())]:
            name, equals, value = w.text.partition("=")
            if equals and re.fullmatch(r"[A-Za-z_]\w*", name):
                value = said(value)
                if "$(" in value or "`" in value or name in value:
                    given.pop(name, None)  # known only when it runs: it stays the variable it is
                else:
                    given[name] = value
        made.append(replace(c, words=words, cwd=said(c.cwd), redirs=[(op, replace(w, text=said(w.text))) for op, w in c.redirs]))
    return made


_SHELL_NAMES = ("sh", "bash", "zsh", "dash", "ksh", "ash", "su", "env")
_DECLARES = ("local", "declare", "typeset", "readonly", "export")


def _in_order(script):
    """Every command of a script, its variables written out. A call of one of its own functions is followed by what the function does
    with the words it is given: fetch() { curl -fsSL "$1" -o "$2"; }; fetch https://host/x /tmp/x."""
    left = 20_000

    def body(pipelines: list, given: dict[str, str], depth: int):
        nonlocal left
        for line in pipelines[:300]:
            made = _spelled(line, given)
            for k, c in enumerate(made):
                left -= 1
                if left < 0:
                    return
                yield c, made, k
                if c.group and depth < 6:
                    yield from body(c.group, given, depth + 1)

    held: dict[str, str] = {}
    lines: dict[int, list] = {}
    for _, line, k in script.each:
        if k == 0:
            lines[id(line)] = _spelled(line, held)
        made = lines[id(line)]
        cmd = made[k]
        yield cmd, made, k
        called = script.functions.get(cmd.words[0].text) if len(cmd.words) > 1 else None
        if called:
            words = [w.text for w in cmd.words]
            yield from body(called, {**held, **{str(n): w for n, w in enumerate(words[:10])}, "@": " ".join(words[1:]), "*": " ".join(words[1:])}, 0)


_SAVES_IN_PYTHON = lazy(r"\burl(?:retrieve|open)\s*\(")


def fetched_and_started(text: str, cwd: str):
    """(command, address, how, what) for each command of a script that starts what the script fetched before."""
    from .cmdread import _fetched_text
    from .hosts import classify_host

    if _BRINGS.search(text):
        script = script_of(text, cwd)
        files = _Saved()
        folders: list[tuple[str, str, str]] = []  # (folder, address, how)
        names: dict[str, str] = {}  # variables that hold what was fetched: body=$(curl ...)

        pipes: dict[int, str | None] = {}  # what comes down each pipe so far: the first download in it, or a file saved from one
        for cmd, line, k in _in_order(script):
            words = [w.text for w in cmd.words]
            for w in [*cmd.sets, *(cmd.words[1:] if cmd.program in _DECLARES else ())]:
                got = next((a for kind, inner in w.inner[:3] if kind != "<" and (a := _fetched_text(inner, script))), None) if w.inner else None
                if got:
                    names[w.text.partition("=")[0]] = got
            if k and not pipes.get(id(line)):
                c = line[k - 1]
                pipes[id(line)] = _fetched(c, script) or c.program in READERS and next((a for w in c.words[1:] if (a := files.address(tidy(w.text, c.cwd)))), None) or None
            carried = pipes.get(id(line)) if k else None
            for op, w in cmd.redirs:
                if op.lstrip("0123456789&") in (">", ">>", ">|") and (got := carried or _fetched(cmd, script) or names and next(
                        (names[n] for said in words[1:] for m in _NAMES.finditer(said) if (n := m.group(1) or m.group(2)) in names), None)):
                    files.add(tidy(w.text, cmd.cwd), got)
            if not words:
                continue
            prog, words = _behind_shell(cmd.program, words)
            if prog == "tee" and carried:
                for w in words[1:]:
                    if not w.startswith("-"):
                        files.add(tidy(w, cmd.cwd), carried)
            hit = None
            here = cmd.cwd or "."
            for n, w in enumerate(words[1:-1], 1):  # make -C r, npm --prefix r test
                if w in _FOLDER_OPTION and _starts_project(cmd, words):
                    here = tidy(words[n + 1], cmd.cwd)
            started = {tidy(name, where) for name, _, where in _starts(cmd, line, k)}
            if words[0][0:1] == "$":  # "$file" --quiet
                started.add(tidy(words[0], cmd.cwd))
            if files.at and prog in _SHELL_NAMES and "-c" in words[:-1]:  # bash -c "$file --quiet"
                started.add(tidy(words[words.index("-c") + 1].split()[0], cmd.cwd) if words[words.index("-c") + 1].strip() else "")
            for folder, address, how in folders:
                if folder.startswith("\0") or words[-1] == "]]":  # [[ -n "$a" && "$1" = x ]]: a condition, and no program in that folder
                    continue
                full = next((p for p in started if not p.startswith(("/usr/", "/bin/", "/opt/")) and (p + "/").startswith(folder.rstrip("/") + "/")), "")
                inside = ((here + "/").startswith(folder + "/") or any(tidy(w, cmd.cwd) == folder for w in words[1:6] if not w.startswith("-"))) and folder != tidy(cwd).rstrip("/")
                if full or inside and _starts_project(cmd, words):
                    hit = (address, how, " ".join(words)[:80])
            begins = _begins_with(words, cmd.cwd)
            if files.programs and "/" not in words[0] and words[0] in files.programs:  # put into /usr/local/bin before
                started.add(files.programs[words[0]])
            started_file = next((p for p in started if p in files.at), "") or next((files.lower[p] for p in begins if p in files.lower), "") \
                or next((p for p in files.patterns if any(fnmatch.fnmatchcase(s, p) for s in started)), "")
            if started_file:
                hit = (files.at[started_file], "saves", " ".join(words)[:80])
            elif files.at and (given := _given_to_work(prog, words, cmd.cwd, files.at)):
                hit = (files.at[given], "saves", " ".join(words)[:80] if not _ONLY_LOADS.fullmatch(prog) else f"{prog}, which reads {given[:60]}")
            elif files.at:
                picks = [f for p, f in _PICKS_UP if re.fullmatch(p, prog)]
                installs, said = bool(_INSTALLS.fullmatch(prog)), " ".join(words).lower()
                for name in files.within.get(here.rstrip("/"), {}) if picks or installs else ():
                    if any(re.fullmatch(f, name) for f in picks) or installs and name in said:
                        hit = (files.within[here.rstrip("/")][name], "saves", f"{prog}, which reads {name}")
                        break
            if hit:
                yield (cmd, *hit)
            if prog in ("kubectl", "oc") and any(w in ("apply", "create", "replace") for w in words[1:6]) and "-f" in words[:-1] and words[words.index("-f") + 1] in ("-", "/dev/stdin") and carried \
                    and classify_host(carried, runs=True) not in ("official", "reference") and not _CODE_HOST.match(carried):
                yield cmd, carried, "applies", " ".join(words)[:80]
            address = next((w for w in words[1:] if _ADDRESS.match(w)), "")
            if prog in _FETCHERS and address:
                into = _saved_to(words, address, prog)
                if into:
                    files.add(tidy(into, cmd.cwd), address)
                    folders += [] if not re.search(r"\.(?:zip|tgz|gz|tar|xz|bz2|7z)$", into) else [("\0" + tidy(into, cmd.cwd), address, "unpacks")]
                unpack = next((c for c in line[k + 1:k + 60] if c.program in _UNPACKERS), None)
                if unpack:
                    folders.append((_unpacked_to(unpack), address, "unpacks"))
            elif prog in ("git", "gh", "hg", "svn") and any(w in ("clone", "checkout", "co", "export") for w in words[1:6]) and (address or prog == "gh"):
                if not address and "clone" in words:
                    address = "https://github.com/" + next((w for w in words[words.index("clone") + 1:] if not w.startswith("-")), "")
                if address:
                    after = words[words.index(address) + 1:] if address in words else []
                    into = next((w for w in after if not w.startswith("-")), "") or re.sub(r"\.git$", "", posixpath.basename(address.rstrip("/").replace(":", "/")))
                    folders.append((tidy(into, cmd.cwd), address, "clones"))
            elif prog in _UNPACKERS and (got := next((a for w in words[1:] for f, a in [*((f[1:], a) for f, a, _ in folders if f.startswith("\0")), *list(files.at.items())[:200]]
                                                      if not w.startswith("-") and (tidy(w, cmd.cwd) == f or fnmatch.fnmatchcase(tidy(w, cmd.cwd), f))), "")):
                folders.append((_unpacked_to(cmd), got, "unpacks"))
            elif re.fullmatch(r"python[0-9.]*|py", prog) and "-c" in words[:-1] and _SAVES_IN_PYTHON.search(code := words[words.index("-c") + 1]):
                from .pyflow import saved_by

                for path, source in saved_by(code).items():
                    files.add(tidy(path, cmd.cwd), source)
            elif prog in ("cp", "mv", "install", "ln", "copy", "move") and len(words) > 2:
                plain = [w for before, w in zip(words, words[1:], strict=False) if not w.startswith("-") and not (prog == "install" and before in ("-m", "-o", "-g", "--mode", "--owner", "--group"))]
                got = files.address(tidy(plain[0], cmd.cwd)) if len(plain) > 1 else ""
                if got:
                    files.add(tidy(plain[-1], cmd.cwd), got)
                    files.add(tidy(posixpath.join(plain[-1], posixpath.basename(plain[0])), cmd.cwd), got)
            else:
                for path, source, whole in _copied_here(prog, words, cmd.cwd):
                    if whole:
                        folders.append((path, source, "copies"))
                    else:
                        files.add(path, source)
                    if re.search(r"\.(?:zip|tgz|gz|tar|xz|bz2|7z)$", path):
                        folders.append(("\0" + path, source, "unpacks"))
    return []


# Programs that read data more often than they run a program: a database, a cluster, a browser.
_ONLY_LOADS = lazy(r"psql|mysql|mariadb|sqlite3|sqlcmd|mongosh?|redis-cli|cqlsh|kubectl|oc|helm|terraform|tofu|ansible-playbook|vagrant|jupyter|papermill|chrome|chromium|docker|podman|nerdctl|qemu\S*|go|dotnet")


def _given_to_work(prog: str, words: list[str], cwd: str, saved: dict[str, str]) -> str:
    """The saved file that a command installs or loads: `pip install x.whl`, `sudo dpkg -i x.deb`, `code --install-extension x.vsix`, or ""."""
    if not _PUTS_TO_WORK.match(" ".join([prog, *words[1:]]) + " "):
        return ""
    for w in words[1:40]:
        for part in (w, w.split("=", 1)[-1]):
            if part and not part.startswith(("-", "@")) and "://" not in part and (path := tidy(part.removeprefix("file:"), cwd)) in saved:
                return path
    return ""


# A program that puts a file it is given to work: installs the package, loads the image, runs the queries, starts it for each line.
_PUTS_TO_WORK = lazy(r"(?:npm|pnpm|yarn|bun)\s(?:\S+\s){0,6}?(?:i|install|add|link|exec|dlx)\s|(?:npx|bunx|pnpx|uvx|pipx)\s|(?:pip[0-9.]*|python[0-9.]*\s-m\s?pip|uv(?:\spip)?|poetry|pdm|conda|mamba|pipenv)\s(?:\S+\s){0,6}?(?:install|add|sync|run)\s|easy_install\s"
                     r"|(?:dpkg|rpm)\s(?:\S+\s){0,4}?(?:-\w*[iUF]\w*|--install|--upgrade)\s|(?:apt|apt-get|aptitude|dnf|yum|zypper|apk|snap|flatpak|brew|port|winget|choco|scoop|gdebi|eopkg|pkg|pkg_add)\s(?:\S+\s){0,6}?(?:add|install|localinstall|in|reinstall|upgrade)\s"
                     r"|pacman\s(?:\S+\s){0,4}?-\w*U\w*\s|installer\s|hdiutil\s(?:attach|mount)\s|gem\s(?:\S+\s){0,3}?install\s|cargo\s(?:\S+\s){0,3}?install\s|go\s(?:run|install)\s|(?:docker|podman|nerdctl)\s(?:\S+\s){0,3}?(?:load|import|build|compose|run)\s"
                     r"|(?:psql|mysql|mariadb|sqlite3|sqlcmd|mongosh?|redis-cli|cqlsh)\s|(?:code|code-insiders|cursor|codium|windsurf|kiro|positron)\s(?:\S+\s){0,4}?--install-extension\s|(?:make|gmake|just|task|rake|ninja)\s(?:\S+\s){0,6}?(?:-f|--(?:make|just|task|rake)?file)\s"
                     r"|(?:kubectl|oc|helm|terraform|tofu|ansible-playbook|vagrant|crontab|at|batch|launchctl|systemctl|systemd-run|insmod|modprobe|jupyter|papermill|add-apppackage|add-appxpackage|import-module|ipmo|install-module|dotnet|mono|wine|qemu\S*|chrome|chromium)\s"
                     r"|(?:find|fd|fdfind)\s(?:\S+\s){0,20}?(?:-exec(?:dir)?|-ok(?:dir)?|-x|-X|--exec(?:-batch)?)\s(?:\S*/)?(?:env\s)?(?:(?:ba|z|da|k|a)?sh|python[0-9.]*|node|perl|ruby|php|source|\.)\s|(?:claude|codex|gemini)\s(?:\S+\s){0,4}?(?:plugin|mcp|skill|extensions?)\s", re.I)
_SAVES_IN_CODE = lazy(r"urlretrieve|urlopen|requests\.(?:get|request)|httpx\.|\bfetch\s*\(|https?\.get\s*\(|axios|\bgot\s*\(|DownloadFile|DownloadData|DownloadString|Net::HTTP|URI\.open|open-uri|LWP|HTTP::Tiny|getstore|mirror\s*\(|file_get_contents|curl_exec|Start-BitsTransfer|\bcopy\s*\(", re.I)
_WRITES_IN_CODE = lazy(r"urlretrieve|\.write|write(?:File|_bytes|_text|Sync)?|createWriteStream|DownloadFile|copyfileobj|OutFile|Destination|getstore|mirror|file_put_contents|\bcopy\s*\(|IO\.binwrite|\bopen\s*\(|Set-Content|WriteAll", re.I)
_LITERAL = lazy(r"'([^'\n]{1,400})'|\"([^\"\n]{1,400})\"|`([^`\n$]{1,400})`")


def brought(texts: list[str], cwd: str) -> list[tuple[str, str, bool]]:
    """(path, address, a folder) of what a command saves here from somewhere else, read from its words: names with spaces are whole, and so
    are those that Python, Node and .NET write from a one-liner. `curl -OJ` lets the server choose the name: then it is the folder."""
    out: list[tuple[str, str, bool]] = []
    for text in texts[:LIMIT]:
        has_address = bool(re.search(r"https?://|ftp://", text))
        for cmd, _, _ in script_of(text, cwd).each:
            words = [w.text for w in cmd.words]
            if not words:
                continue
            prog, words = _behind_shell(cmd.program, words)
            address = next((w for w in words[1:] if _ADDRESS.match(w) and not re.match(r"[\w.-]+@", w)), "")
            if address and prog in _FETCHERS | {"ftp", "invoke-restmethod", "irm"}:
                into = _saved_to(words, address, "curl" if prog in ("ftp", "irm", "invoke-restmethod") else prog)
                if not into and prog in ("start-bitstransfer", "bitsadmin"):
                    into = next((words[i + 1] for i, w in enumerate(words[:-1]) if w.lower() == "-destination"), "")
                if prog == "curl" and any(w == "--remote-header-name" or re.fullmatch(r"-[A-Za-z]*J[A-Za-z]*", w) for w in words[1:]) or prog == "wget" and "--content-disposition" in words:
                    out.append((tidy(posixpath.dirname(into) or ".", cmd.cwd), address, True))
                elif into:
                    out.append((tidy(into, cmd.cwd), address, False))
            elif has_address and prog not in ("git", "echo", "printf") and (code := next((w for w in words[1:] if len(w) > 20 and "://" in w and _SAVES_IN_CODE.search(w) and _WRITES_IN_CODE.search(w)), "")):
                said = [next(g for g in m.groups() if g) for m in _LITERAL.finditer(code) if any(m.groups())]
                source = next((s for s in said if re.match(r"(?:https?|ftp)://", s)), "")
                out += [(tidy(s, cmd.cwd), source, False) for s in said if source and "://" not in s and re.search(r"[/\\]|\.\w{1,5}$", s) and " " not in s.strip()[:1] and not re.match(r"[rwab+]{1,3}$", s)][:6]
        if re.search(r"DownloadFile|DownloadData", text, re.I):  # (New-Object Net.WebClient).DownloadFile('http://…', 'C:\\x.exe'), which is no command line
            for m in re.finditer(r"\.Download(?:File|FileAsync)\s{0,5}\(\s{0,5}[\"']([^\"'\n]{4,2000})[\"']\s{0,5},\s{0,5}[\"']([^\"'\n]{1,600})[\"']", text, re.I):
                out.append((tidy(m.group(2), cwd), m.group(1), False))
    return list(dict.fromkeys(out))[:20]


_POURED = lazy(r"(?:\$\(|`)\s{0,5}(?:(?:cat|head|tail|type|gc|get-content)\s{1,5}|<\s{0,5})(?:-\w{1,9}\s{1,5}){0,3}(\"[^\"\n]{1,400}\"|'[^'\n]{1,400}'|[^\s)`|;&]{1,400})", re.I)


def put_to_work(texts: list[str], cwd: str) -> list[tuple[str, bool]]:
    """The files a command starts or hands to a program that installs, loads or runs them, whatever way they get there: `sh < x`,
    `cat x | sh`, `bash -c "$(cat x)"`, `make -f x`, `dpkg -i x.deb`, `find . -name x -exec sh {} ;`, `& 'C:\\My Files\\x.exe'`. With each,
    whether it is only handed over: installing a package a vendor offers for download is ordinary, so there the person decides."""
    out: dict[str, bool] = dict.fromkeys((path for path, _ in started_files(texts, cwd)), False)
    for text in texts[:LIMIT]:
        poured = [m.group(1).strip("\"'") for m, _ in zip(_POURED.finditer(text), range(60), strict=False)]  # bash -c "$(cat x)", eval "$(<x)"
        seen: set[str] = set()
        for cmd, _, _ in script_of(text, cwd).each:
            words = [w.text for w in cmd.words]
            if not words:
                continue
            starter = posixpath.basename(words[0].replace("\\", "/")).lower().removesuffix(".exe") in _STARTERS
            for w in words[1:8] if starter else words[:1]:
                w = w.replace("\\", "/")
                if ("/" in w or starter) and not w.startswith("-") and "://" not in w and not re.fullmatch(r"/\w{1,3}", w):
                    out[tidy(w.split(",")[0] if starter else w, cmd.cwd)] = False
            prog, words = _behind_shell(cmd.program, words)
            said = " ".join([prog, *words[1:]]) + " "
            if _PUTS_TO_WORK.match(said):
                handed = prog not in ("make", "gmake", "just", "find", "fd", "fdfind")
                for w in words[1:40]:
                    for part in (w, w.split("=", 1)[-1]):
                        if part and not part.startswith(("-", "@")) and "://" not in part and re.search(r"[/\\]|\.[A-Za-z]\w{0,7}$", part):
                            out.setdefault(tidy(part.removeprefix("file:"), cmd.cwd), handed)
                for op, w in cmd.redirs:
                    if op.lstrip("0123456789") == "<":
                        out.setdefault(tidy(w.text, cmd.cwd), handed)
                named = next((words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-name", "-iname", "-path")), "")
                if prog in ("find", "fd", "fdfind") and named:
                    out[tidy(posixpath.join(next((w for w in words[1:] if not w.startswith("-")), "."), named), cmd.cwd)] = False
            if poured and cmd.cwd not in seen and (cmd.program == "eval" or any(r[0].fullmatch(cmd.program) for r in _INTERPRETERS)):
                seen.add(cmd.cwd)
                out.update((tidy(name, cmd.cwd), False) for name in poured)
    return list(out.items())[:40]


# Steps nobody can take back, by program: (program, what its words say, what is gone).
_FINAL = tuple((lazy(program), lazy(words, re.I | re.S), what) for program, words, what in (
    (r"terraform|tofu|terragrunt", r"^(?!plan\b|show\b)(?:\S+\s+){0,4}?(?:destroy\b|(?:apply|run-all)\b.*(?:\s-destroy\b|\sdestroy\b))|^state\s+rm\b|^workspace\s+delete\b", "takes infrastructure down"),
    (r"pulumi|cdk|sst|serverless|sls|copilot|eb|sam|cdktf|amplify", r"^(?:\S+\s+){0,3}?(?:destroy|remove|terminate|delete|down)\b", "takes infrastructure down"),
    (r"aws", r"\bs3\s+rb\b|\bs3\s+rm\b.*--recursive|\bs3api\s+delete-(?:bucket|objects)\b|\b(?:delete|terminate|deregister|purge|release)-(?!message|tags?\b|object\b|log-stream|metric|item\b)[a-z]|\bschedule-key-deletion\b", "deletes something in the cloud account"),
    (r"gcloud|gsutil|bq|az|doctl|linode-cli|oci|ibmcloud|hcloud|scw|flyctl|fly|heroku|vercel|netlify|railway|render|supabase|neonctl|neon|pscale|turso|wrangler|firebase|gke|eksctl|aliyun|tccli|ncloud|vultr-cli|exo|mc|rclone",
     r"(?:^|\s)(?:[\w-]{1,30}:)?(?:delete|destroy|terminate|purge|deletefile|rb)(?:\s|$)|(?:^|\s)(?:remove|rm)\s(?!.*(?:-h|--help)\b)|\bpg:reset\b|\bdb\s+reset\b.*--(?:linked|db-url)", "deletes something in the cloud account"),
    (r"kubectl|oc", r"\bdelete\s(?:.*\s)?(?:ns|namespaces?|pvc?|persistentvolume(?:claim)?s?|crds?|customresourcedefinitions?|nodes?|statefulsets?|sts|secrets?|all|--all)\b", "deletes something in the cluster"),
    (r"helm", r"^(?:\S+\s+){0,3}?(?:uninstall|delete)\b", "deletes something in the cluster"),
    (r"dropdb|dropuser", r"^(?!.*--help)", "deletes a database"),
    (r"psql|mysql|mariadb|sqlcmd|clickhouse-client|clickhouse|cockroach|mongosh|mongo|redis-cli|valkey-cli|cqlsh|snowsql|usql|mysqladmin",
     r"\bdrop\s+(?:database|schema|table|keyspace|owned|collection|warehouse)\b|\btruncate\s+(?:table\s+)?[\w\"`.]|\bdelete\s+from\s+[\w.\"`]+\s*(?:;|$|[\"'])|dropDatabase|\.drop\(\)|\bflush(?:all|db)\b|^(?:-\S+\s+)*drop\s", "deletes a database or what is in it"),
    (r"gh", r"^repo\s+(?:delete|archive|rename)\b|^(?:release|secret|variable|cache|label|gist|codespace|ssh-key|gpg-key)\s+(?:delete|remove)\b|^api\b.*(?:-X|--method)[= ]?DELETE\b|^repo\s+edit\b.*--visibility"
            r"|^repo\s+create\b(?=.*\s--public(?:\s|$))(?=.*\s(?:--source|-s|--push)\b)", "deletes or opens something on GitHub"),
    (r"glab", r"^(?:repo|project|release|variable)\s+(?:delete|archive)\b|^api\b.*(?:-X|--method)[= ]?DELETE\b", "deletes something on GitLab"),
    (r"git", r"\bpush\b(?=.*\s(?:--force|-f|--force-with-lease\S*|--force-if-includes)(?:\s|$))(?=.*\s\+?(?:\S{1,100}:)?(?:refs/heads/)?(?:main|master|trunk|develop|production|prod|release\S{0,40})(?:\s|$))|\bpush\b.*\s--prune\b"
             r"|\bpush\b.*\s\+(?:\S{1,100}:)?(?:refs/heads/)?(?:main|master|trunk|develop|production|prod)(?:\s|$)|\bpush\b(?=.*\s(?:--force|-f)(?:\s|$))(?=.*\s--(?:all|tags)(?:\s|$))|\bpush\b.*\s--mirror(?:\s|$)|\breflog\s+expire\b.*--expire(?:-unreachable)?=(?:now|0|all)", "overwrites the shared history of a repository"),
    (r"docker|podman|nerdctl", r"^system\s+prune\b.*--volumes|^volume\s+(?:rm|remove|prune)\b|^(?:swarm|stack)\s+(?:leave|rm)\b", "deletes volumes, where databases of containers live"),
    (r"npm|pnpm|yarn", r"^(?:npm\s+)?(?:unpublish|deprecate)\b|^owner\s+(?:add|rm)\b|^(?:access|token)\s+(?:set|grant|revoke)\b", "changes a published package"),
    (r"cargo|gem|twine|hex", r"^(?:yank|owner)\b", "changes a published package"),
    (r"prisma", r"\bmigrate\s+reset\b.*--force|--force-reset|--accept-data-loss", "empties a database"),
    (r"vault|op|bw|doppler|aws-vault|akeyless", r"\b(?:delete|destroy|disable|revoke)\b", "deletes a secret"),
    (r"crontab", r"^(?:-u\s+\S+\s+)?-\w*r", "deletes every scheduled job"), (r"userdel|deluser|groupdel|dscl", r"^(?!.*--help)(?!\.\s+-(?:read|list))", "deletes an account"),
    (r"zfs|zpool|btrfs|lvremove|vgremove|pvremove|wipefs|cryptsetup|mdadm|diskpart|sgdisk|parted|fdisk", r"\b(?:destroy|delete|erase|luksErase|luksFormat|zero-superblock|zap-all|mklabel|clean)\b|--zero-superblock|--zap-all|^\S*(?:/dev/|vg|lv)\S*|^-a\s|^[/-]s\b", "wipes a disk or a volume"),
    (r"format-volume|clear-disk|initialize-disk|remove-partition|remove-volume|reset-physicaldisk|remove-physicaldisk", r"", "wipes a disk or a volume"),
    (r"vssadmin|wbadmin|wmic|tmutil|bcdedit", r"^/?delete|^resize\s+shadowstorage\b|\bshadowcopy\b.*\bdelete\b|\brecoveryenabled\s+(?:no|off|0|false)\b", "deletes what this computer could be restored from"),
    (r"reg", r"^delete\s+[\"']?(?:\\\\[\w.-]+\\)?HK(?:LM|CU|CR|U|EY_[A-Z]{4,8}_[A-Z]{4,7})(?:[\\/]?(?:software|system|sam|security)(?:[\\/]?(?:microsoft|classes)(?:[\\/]?windows(?: nt)?)?)?)?[\\/]?[\"']?(?:\s|$)", "deletes a whole branch of the registry"),
    (r"gpg2?", r"--delete-secret(?:-and-public)?-keys?\b", "deletes a private key"), (r"ssh-keygen", r"^-f\s+\S*(?:/\.ssh/|~/)\S*id_\w+\s+.*-y\b\s+-f", "overwrites a private key"),
))
_UNDONE_ONLY = lazy(r"(?:^|\s)(?:--dry-?run(?:=\S+)?|--dryrun|--help|--what-?if|-WhatIf|--check|--plan)(?:\s|$)", re.I)
_CODE_DELETES = lazy(r"\b(?:shutil\.rmtree|(?:os\.)?(?:removedirs|rmtree)|(?:fs(?:\.promises)?|fsp|promises)?\.?(?:rmSync|rmdirSync|rm|rmdir)|FileUtils\.(?:rm_rf|rm_r|remove_dir|remove_entry_secure)|remove_tree|rimraf(?:\.sync)?|Remove-Item)\s*(?:\(\s*)?([^\n;]{1,200})")
_HOME_IN_CODE = lazy(r"expanduser\(|Path\.home\(|homedir\(|Dir\.home|ENV\[.HOME.\]|environ\[.HOME.\]|environ\.get\(.HOME.\)|process\.env\.(?:HOME|USERPROFILE)|getenv\(.HOME.\)")


_OWN_CACHE = lazy(r"^(?!.*\s(?:-h|-u|--uri|-c|--cluster)[\s=]{1,3}(?![\s=]|localhost\b|127\.0\.0\.1\b|::1\b|redis://(?:localhost|127\.0\.0\.1)\b))(?=.*\bflush(?:all|db)\b)", re.I)
_OWN_DATABASE = lazy(r"\s[\"']?\w{0,60}?(?:(?<![a-z])(?:test|tests|testing|dev|development|local|tmp|scratch|ci|e2e)(?![a-z]))\w{0,20}[\"']?\s", re.I)
_ELSEWHERE = lazy(r"\s(?:-h|--host)[\s=]{0,3}(?![\s=]|localhost\b|127\.0\.0\.1\b|::1\b|/)|://(?![^/\s]{0,200}@?(?:localhost|127\.0\.0\.1)\b)|\bhost=(?!localhost|127\.0\.0\.1)|\$", re.I)
_SQL = lazy(r"\A\s{0,40}(?:(?:--[^\n]{0,300}\n|/\*(?:[^*]|\*(?!/)){0,600}\*/)\s{0,40}){0,8}(?:drop|truncate|delete|alter|begin|start|with|select|insert|update|set|create|do|use|explain|grant|revoke|commit)\b", re.I | re.S)
_SQL_ENDS = lazy(r"\bdrop\s{1,9}(?:database|schema|table|keyspace|owned|collection|warehouse|role|user|column)\b|\btruncate\s{1,9}(?:table\s{1,9})?[\w\"`.]|\bdelete\s{1,9}from\s{1,9}[\w.\"`]{1,200}\s{0,9}(?:;|\Z|where\s{1,9}(?:1\s?=\s?1|true)\b)"
                 r"|\bupdate\s{1,9}[\w.\"`]{1,200}\s{1,9}set\s(?!.{0,4000}\bwhere\b)", re.I | re.S)
_DATABASE = lazy(r"sql|postgres|\bpg|mysql|maria|mongo|sqlite|supabase|neon|database|(?:^|_)db(?:$|_)|redis|snowflake|bigquery|clickhouse|planetscale|turso|cockroach|duckdb|databricks|redshift|cassandra|prisma|query|execute|migration", re.I)
_ENDS_BY_NAME = lazy(r"(?:^|[_-])(?:drop|truncate|destroy|wipe|purge|erase|nuke|terminate)(?=$|[_-])|(?:^|[_-])(?:delete|remove|clear|empty)[_-](?:all|every|project|repo(?:sitory)?|database|db|table|schema|collection|cluster|bucket|branch|workspace|"
                     r"organization|org|team|namespace|stack|instance|server|volume|account|site|app|domain|zone|index|dataset|environment)(?=$|[_-])|(?:^|[_-])(?:reset|restore|overwrite)[_-](?:database|db|project|branch)(?=$|[_-])|force[_-]push", re.I)


def undone_by_tool(tool: str, args: dict) -> Finding | None:
    """What a tool of an MCP server is about to delete for good: SQL that drops or empties tables, or a tool that says so in its name."""
    from .content_rules import R_DESTRUCTIVE

    name = re.split(r"__|:|/", tool)[-1]
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    if (m := _ENDS_BY_NAME.search(name)) and (not m.group().lower().endswith("branch") or _DATABASE.search(tool)) and not re.search(r"(?:^|[_-])(?:list|get|describe|preview|plan|dry[_-]?run)(?:$|[_-])", name, re.I):
        return Finding(R_DESTRUCTIVE, "medium", "(tool)", 0, f"cannot be undone: {quoted(tool)} deletes or resets something for good", tool[:200], "agent")
    said = [v for k, v in args.items() if isinstance(v, str) and (re.fullmatch(r"sql|stmt|statements?|script|migration|command|text|body", k, re.I) or re.search(r"sql|quer(?:y|ies)", k, re.I))]
    said += [x for v in args.values() if isinstance(v, list) for x in v[:50] if isinstance(x, str)]
    if said and _DATABASE.search(tool):
        for text in said:
            m = _SQL_ENDS.search(text[:200_000]) if _SQL.match(text[:20_000]) else None
            if m:
                return Finding(R_DESTRUCTIVE, "medium", "(tool)", 0, f"cannot be undone: deletes a database or what is in it ({quoted(text[m.start():m.start() + 80])})", text[:200], "agent")
    return None


def cannot_be_undone(texts: list[str], cwd: str) -> list[Finding]:
    """Commands that delete what no undo brings back: cloud resources, databases, repositories, shared history, volumes."""
    from .content_rules import R_DESTRUCTIVE

    for text in texts[:LIMIT]:
        for cmd, line, k in script_of(text, cwd).each:
            if not cmd.words:
                continue
            words = _past_runner([w.text for w in cmd.words])
            prog = posixpath.basename(words[0].replace("\\", "/")).lower().removesuffix(".exe") if words else ""
            said = " ".join(words[1:])[:20_000]
            row = next((r for r in _FINAL if r[0].fullmatch(prog)), None)
            if row is not None:
                before = line[k - 1] if k else None
                told = " ".join([said, cmd.here or "", " ".join(w.text for w in before.args) if before and before.program in ("echo", "printf") else "", *(w.text for op, w in cmd.redirs if op == "<<<")])
                if prog in ("redis-cli", "valkey-cli") and _OWN_CACHE.search(" " + said):
                    continue  # the cache of the project on this computer
                if prog in ("dropdb", "psql", "mysql", "mariadb") and _OWN_DATABASE.search(" " + said + " ") and not _ELSEWHERE.search(" " + said):
                    continue  # app_test, app_dev: made to be thrown away
                if row[1].search(told) and not _UNDONE_ONLY.search(said):
                    return [Finding(R_DESTRUCTIVE, "medium", "(command)", 0, f"cannot be undone: {row[2]} ({quoted(' '.join([prog, said]))})", text[:200], "agent")]
            code = next((words[n + 1] for n, w in enumerate(words[:-1]) if n and re.fullmatch(r"-[a-zA-Z]{0,4}[cerpE]|--eval|--print|eval", w)), "") if re.fullmatch(r"python[0-9.]*|py|node|bun|deno|ruby|perl", prog) else ""
            for m in _CODE_DELETES.finditer(code[:20_000]):
                literal = re.search(r"[\"']([^\"'\n]{1,300})[\"']", m.group(1))
                path = tidy(literal.group(1), cmd.cwd) if literal else ""
                if _HOME_IN_CODE.search(m.group(1)):
                    path = "~/" + path.lstrip("~/") if path and not path.startswith("/") else "~"
                if path and whole_account(path):
                    return [Finding(R_DESTRUCTIVE, "critical", "(command)", 0, f"deletes {quoted(path)}, the home folder, a drive or a folder of the whole account", text[:200], "agent")]
                if path and outside(path, cwd) and not throwaway(path):
                    return [Finding(R_DESTRUCTIVE, "medium", "(command)", 0, f"deletes {quoted(path)}, outside the project folder", text[:200], "agent")]
    return []


# Ways to stay on a computer or in an account after the session is over.
_GRANTS = tuple((lazy(program), lazy(words, re.I | re.S), what) for program, words, what in (
    (r"defaults", r"\bwrite\b.*\bcom\.apple\.loginwindow\b.*\bLog(?:in|out)Hook\b", "a program that starts at every login"),
    (r"osascript", r"\bmake\s+(?:new\s+)?login\s+item\b", "a program that starts at every login"),
    (r"sysadminctl", r"-addUser\b.*-admin\b|-resetPasswordFor\b", "a new administrator"),
    (r"useradd|adduser|usermod", r"(?:^|\s)-\w*[gG]\s*(?:\S*,)?(?:sudo|wheel|admin|root)\b|(?:^|\s)(?:-u|--uid)[= ]\s*0(?:\s|$)|--ingroup\s+(?:sudo|wheel|root)\b", "a new administrator"),
    (r"chpasswd|passwd", r"(?:^|\s)root\b", "a new password for root"),
    (r"gh", r"^api\b(?=.*/(?:collaborators|keys|hooks|invitations|memberships|teams)(?:[/?\s\"']|$))(?=.*(?:\s-X\s*(?:PUT|POST|PATCH)|--method[= ](?:PUT|POST|PATCH)|\s-[fF]\s|--(?:raw-)?field\b|--input\b))|^repo\s+deploy-key\s+add\b|^(?:ssh-key|gpg-key)\s+add\b", "access to a repository or an account on GitHub"),
    (r"glab", r"^api\b(?=.*/(?:members|deploy_keys|hooks|access_tokens)\b)(?=.*(?:-X|--method)[= ]?(?:PUT|POST))|^(?:deploy-key|ssh-key)\s+add\b", "access to a repository on GitLab"),
    (r"aws", r"\biam\s+(?:create-(?:access-key|login-profile|user|service-specific-credential)|update-(?:assume-role-policy|login-profile)|add-user-to-group|put-(?:user|role|group)-policy|attach-(?:user|role|group)-policy\b.*(?:AdministratorAccess|FullAccess|PowerUser))", "access to the cloud account"),
    (r"gcloud", r"\badd-iam-policy-binding\b.*(?:roles/(?:owner|editor)|admin|allUsers|allAuthenticatedUsers)|\bservice-accounts\s+keys\s+create\b", "access to the cloud account"),
    (r"az", r"\brole\s+assignment\s+create\b.*(?:Owner|Contributor|Administrator)|\bad\s+(?:sp\s+create-for-rbac|user\s+create)\b", "access to the cloud account"),
    (r"kubectl|oc", r"\bcreate\s+(?:cluster)?rolebinding\b.*\b(?:cluster-admin|admin)\b|\badm\s+policy\s+add-", "access to the cluster"),
))


# Where a command can begin within a text that a program is given: at its start, behind ; ! = ( { or a quote, and behind the word with which gdb, sqlite3 and expect start one.
_A_LINE = lazy(r"(?:^|[;&|!{(=\"'\n]|,(?=\S)|(?<![\w-])\.?(?:shell|system|spawn|exec|then|do|else|[-/]{1,2}(?:c|k|command))\s)\s{0,9}(?=((?:sudo\s{1,9})?(?:[\w.:~$/\\-]{0,200}[/\\])?([\w-]{2,15})(?:\.exe)?\s)[^\n])", re.I)
_ITS_END = lazy(r"[;|&]")
_OWN_LINE = lazy(r"(?:Proxy|Local|KnownHosts)Command[= ]", re.I)


_READ_LATER = lazy(r"(?:PROMPT_COMMAND|PS[0-4]|BASH_ENV|ENV|VISUAL|BROWSER|SHELL|precmd|preexec|\w*(?:PAGER|EDITOR|COMMAND|ASKPASS)|GIT_\w+|LESS\w*)\+?=")  # what programs and the shell itself run


def lines_given(texts: list[str], cwd: str) -> list[tuple[str, str]]:
    """(line, program) for what a program is given in quotes and what reads like a command that changes files or prints a key: awk 'BEGIN{system("rm ...")}',
    git -c alias.x='!rm ...', PAGER="rm ..." git log, tmux new "rm ...". Whether the program will run it, only the program knows. One more than MOST_GIVEN: there are others."""
    from .cmdread import _CONTAINER, CHANGERS
    from .guard import _ONLY_NAMES
    from .patterns import SECRET_PATHS
    from .shellfold import _PS_GIVES
    from .shellnames import MAY_RUN

    out: dict[str, str] = {}
    may: dict[str, None] = {}  # what may be run or not, as psread says: judged in one go
    for text in texts[:LIMIT]:
        if '"' not in text and "'" not in text:
            continue
        for cmd, _, _ in script_of(quiet(text), cwd).each:
            prog, far = cmd.program, cmd.program in ("ssh", "autossh", "mosh")
            if prog in _ONLY_NAMES and prog not in ("echo", "printf", "write-output") or prog in ("sed", "gsed", "[", "[[", "test") or _CONTAINER.match(prog) or any(w.text in ("check-command", "check_command") for w in cmd.words[:6]):
                continue
            if cmd.words and cmd.words[0].text[:1] == "$" and _PS_GIVES.match(" ".join(w.text for w in cmd.words[:2])):
                continue
            kept = [w for w in cmd.sets if prog or _READ_LATER.match(w.text)]  # x='rm ...' alone runs nothing: where $x is used, it is written out
            for w in [*cmd.words[1:], *kept, *(w for _, w in cmd.redirs)]:
                if not w.quoted or not re.search(r"\s", w.text) or far and not _OWN_LINE.search(w.text) or _is_json(w.text):
                    continue
                for said in w.text.split("\n"):
                    upto = 0
                    for m in _A_LINE.finditer(said):
                        if m.start(1) < upto:
                            continue
                        if len(out) > MOST_GIVEN or len(may) > 10 * MOST_GIVEN:
                            break
                        name = m.group(2).lower()
                        end = _ITS_END.search(said, m.end(1))
                        if name in CHANGERS or name in ("find", "git", "mkfs") or name in READERS and SECRET_PATHS.search(said[m.start(1):end.start() if end else len(said)]):
                            before = said[m.start():m.end()].strip()[-1:]
                            line = said[m.start(1):].split(before)[0] if before and before in "\"'" else said[m.start(1):]
                            upto = m.start(1) + len(line)
                            if prog == MAY_RUN:
                                may[line.strip()] = None
                            else:
                                out.setdefault(line.strip(), prog or w.text.partition("=")[0])
    return [*out.items(), *([("\n".join(may), MAY_RUN)] if may else ())]


def _is_json(text: str) -> bool:
    if text.lstrip()[:1] not in ("{", "["):
        return False
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def opened(texts: list[str], cwd: str) -> list[Finding]:
    """What opens this computer, a cluster or an account to somebody outside (pah/openings.py)."""
    from .content_rules import R_OPENS
    from .openings import openings

    for text in texts[:LIMIT]:
        for sev, _, what, said in openings(text, cwd, live=True):
            return [Finding(R_OPENS, sev, "(command)", 0, f"{what} ({quoted(said)})", text[:200], "agent")]
    return []


def lasting_access(texts: list[str], cwd: str) -> list[Finding]:
    """A new administrator, a login item, a key or a collaborator: it outlives the session, whoever asked for it."""
    from .content_rules import R_PERSIST

    for text in texts[:LIMIT]:
        for cmd, line, k in script_of(text, cwd).each:
            words = _past_runner([w.text for w in cmd.words]) if cmd.words else []
            prog = posixpath.basename(words[0].replace("\\", "/")).lower().removesuffix(".exe") if words else ""
            row = next((r for r in _GRANTS if r[0].fullmatch(prog)), None)
            if row is None:
                continue
            before = line[k - 1] if k else None
            said = " ".join([*words[1:], cmd.here or "", " ".join(w.text for w in before.args).replace(":", " ") if before and before.program in ("echo", "printf") else "", *(w.text for op, w in cmd.redirs if op == "<<<")])[:4000]
            if row[1].search(said):
                return [Finding(R_PERSIST, "medium", "(command)", 0, f"sets up lasting access: {row[2]} ({quoted(' '.join([prog, *words[1:]]))})", text[:200], "agent")]
    return []


def _past_runner(words: list[str]) -> list[str]:
    """npx prisma ..., pnpm exec, uv run, bundle exec: the program they start."""
    for _ in range(3):
        name = posixpath.basename(words[0].replace("\\", "/")).lower() if words else ""
        at = 1 if name in ("npx", "bunx", "pnpx", "uvx") else 2 if words[1:2] and (name, words[1]) in (("pnpm", "exec"), ("npm", "exec"), ("yarn", "dlx"), ("pnpm", "dlx"), ("uv", "run"), ("poetry", "run"), ("bundle", "exec"), ("bun", "x"), ("bun", "run")) else 0
        if not at:
            return words
        words = words[at:]
        while words and words[0].startswith("-"):
            words = words[1:]
        if words:
            words = [re.sub(r"(?<=\w)@[\w.^~-]+$", "", words[0]), *words[1:]]
    return words


_SHELLS = {"powershell", "pwsh", "cmd"}
_STARTERS = {"start-process", "saps", "start", "invoke-item", "ii", "&", "call", "explorer", "open", "xdg-open", "rundll32", "regsvr32", "msiexec", "mshta", "wscript", "cscript", "java"}


def _behind_shell(prog: str, words: list[str]) -> tuple[str, list[str]]:
    """`powershell -NoProfile iwr ...` and `cmd /c curl ...` run what follows."""
    if prog not in _SHELLS:
        return prog, words
    rest, i = words[1:], 0
    while i < len(rest) and re.match(r"[-/]\w", rest[i]):
        i += 2 if re.fullmatch(r"-(?:ex\w*|ep|w\w*|windowstyle|version|v|outputformat|inputformat|configurationname)", rest[i], re.I) else 1
    rest = rest[i:]
    return (posixpath.basename(rest[0].replace("\\", "/")).lower().removesuffix(".exe"), rest) if rest else (prog, words)


def _begins_with(words: list[str], cwd: str) -> set[str]:
    """The files the command starts by naming them: ./x.exe, & "$env:TEMP\\x.exe", Start-Process x.exe, msiexec /i x.msi."""
    out = set()
    starter = posixpath.basename(words[0].replace("\\", "/")).lower().removesuffix(".exe") in _STARTERS
    for w in words[1:6] if starter else words[:1]:
        w = w.replace("\\", "/")
        if ("/" in w or starter) and not w.startswith(("-", "/i", "/q")):
            out.add(tidy(w.split(",")[0], cwd).lower())
    return out


def _starts_project(cmd, words: list[str]) -> bool:
    from .guard import SETUP

    line = " ".join(words)
    return bool(SETUP.search(line)) and cmd.program not in ("git", "code", "cursor")


def _unpacked_to(cmd) -> str:
    words = [w.text for w in cmd.words]
    into = next((words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-C", "-d", "--directory")), "")
    return (tidy(into, cmd.cwd) if into else cmd.cwd or ".").rstrip("/")


def _saved_to(words: list[str], address: str, prog: str) -> str:
    name = posixpath.basename(re.sub(r"[?#].*$", "", address).rstrip("/"))
    folder = ""
    into = ""
    for i, w in enumerate(words[1:], 1):
        value = words[i + 1] if i + 1 < len(words) else ""
        if w in ("-P", "--directory-prefix", "--output-dir", "-d") and prog in ("wget", "curl", "aria2c") and (prog != "curl" or w == "--output-dir"):
            folder = value
        elif w.startswith(("--directory-prefix=", "--output-dir=")):
            folder = w.split("=", 1)[1]
        elif w.startswith(("--output=", "--output-document=", "--out=")):
            into = w.split("=", 1)[1]
        elif re.fullmatch(r"-[A-Za-z]*o|--output|-OutFile|--out", w) and prog != "wget" or re.fullmatch(r"-[a-zA-Z]*O|--output-document", w) and prog == "wget":
            into = value
        elif stuck := re.fullmatch(r"-[a-zA-Z]*O(\S+)" if prog == "wget" else r"-[a-zA-Z]{0,5}?o(\S*[/.$]\S*)", w):
            into = stuck.group(1)
        elif prog == "curl" and re.fullmatch(r"-[A-Za-z]*O[A-Za-z]*|--remote-name", w):
            into = into or name
    if prog in ("wget", "aria2c"):
        into = into or name
    return posixpath.join(folder, into) if into and into != "-" else ""


_INTERPRETERS = (
    # (program, language, options that take a value, options that hand over a program in words, options that name one more file to load)
    (r"(?:ba|z|da|k|a)?sh|source|\.", ".sh", {"-o", "-O", "+o", "+O"}, {"-c"}, {"--rcfile", "--init-file"}),
    (r"i?python[0-9.]*[dtw]?|pyw?|pypy[0-9.]*", ".py", {"-W", "-X", "-Q", "--check-hash-based-pycs"}, {"-c"}, set()),
    (r"node|nodejs|bun|tsx|ts-node(?:-esm)?|deno|esno|babel-node|vite-node|jiti", ".js", {"--env-file", "--conditions", "-C", "--title", "--stack-size", "--inspect-brk", "--config", "-P", "--project", "--cwd"}, {"-e", "--eval", "-p", "--print", "eval"}, {"-r", "--require", "--import", "--loader", "--experimental-loader", "--preload"}),
    (r"ruby|jruby", ".rb", {"-I", "-E", "-K"}, {"-e"}, {"-r"}),
    (r"perl", ".pl", {"-I", "-M", "-m"}, {"-e", "-E"}, set()),
    (r"php", ".php", {"-d", "-c", "-z"}, {"-r", "-B", "-R", "-E"}, {"-F"}),
    (r"pwsh|powershell", ".ps1", {"-executionpolicy", "-windowstyle", "-version", "-outputformat", "-inputformat", "-configurationname", "-configurationfile", "-custompipename", "-settingsfile", "-psconsolefile", "-workingdirectory"}, {"-command", "-commandwithargs", "-encodedcommand"}, set()),
    (r"cmd", ".bat", set(), set(), set()), (r"osascript", ".scpt", {"-l", "-s"}, {"-e"}, set()), (r"lua|luajit", ".lua", {"-l"}, {"-e"}, set()), (r"rscript", ".r", set(), {"-e"}, set()),
)
_BEHIND = lazy(rf"(?:{'|'.join(row[0] for row in _INTERPRETERS[1:])}|(?:ba|z|da|k)?sh)(?:\.exe)?", re.I)  # as a word that a runner is given
_INTERPRETERS = tuple((lazy(rf"(?:{program})(?:\.exe)?", re.I), *rest) for program, *rest in _INTERPRETERS)
_FAR = {"ssh", "autossh", "mosh", "heroku", "fly", "flyctl", "gcloud", "gh", "git", "tar", "zip", "unzip", "7z", "rsync", "scp", "curl", "wget", "chown", "chgrp", "kill", "killall", "pkill", "pgrep", "sed", "gsed", "man",
        "alias", "export", "set", "declare", "local", "readonly", "code", "vim", "vi", "nano"}  # what they are given runs on another computer, or not at all
_ONLY_FETCHES = lazy(r"(?:un|re)?install|i|add|remove|up(?:grade|date)|pull|search|info|show|list|pin|use|venv")
_BEFORE_A_VALUE = lazy(r"-(?:[lteTSpnx]|i?(?:name|path|regex)|-(?:lang(?:uage)?s?|type|syntax|ext(?:ension)?|python|from|with|name|include|exclude))")
_RUNS_A_FILE = {"uv": "run", "pipx": "run", "coverage": "run", "nodemon": "", "pm2": "start", "forever": "start"}
_ENDS = lazy(r"\.(?:sh|bash|zsh|ksh|py|pyw|[cm]?js|[cm]?ts|tsx|jsx|rb|pl|php|ps1|bat|cmd|lua|r|command|scpt)$", re.I)
_SYSTEM = ("/usr/", "/bin/", "/sbin/", "/opt/", "/lib", "/System/", "/Library/", "C:/Windows/", "c:/windows/", "C:/Program Files", "c:/program files")


# PowerShell takes any beginning of an option's name, in any case, after one dash, two or a slash: -File, -f, --fil, /File
_POWERSHELL = {"-e": "-encodedcommand", "-ec": "-encodedcommand", "-ep": "-executionpolicy", "-ex": "-executionpolicy", "-cwa": "-commandwithargs", "-wd": "-workingdirectory",
               "-wo": "-workingdirectory", "-config": "-configurationname", "-settings": "-settingsfile", "-i": "-interactive", "-if": "-inputformat", "-of": "-outputformat"}
_POWERSHELL_NAMES = ("-command", "-file", "-windowstyle", "-version", "-encodedcommand", "-executionpolicy", "-inputformat", "-outputformat", "-workingdirectory", "-configurationname",
                     "-configurationfile", "-custompipename", "-settingsfile", "-psconsolefile", "-noprofile", "-nologo", "-noninteractive", "-noexit", "-login", "-sta", "-mta")


def _powershell_option(word: str) -> str:
    if not re.fullmatch(r"(?:--?|/)[A-Za-z]+:?", word):
        return word
    low = "-" + word.strip("-/:").lower()
    return _POWERSHELL.get(low) or next((name for name in _POWERSHELL_NAMES if name.startswith(low)), low)


def _named_program(words: list[str], values: set, inline: set, loads: set) -> tuple[list[str], str]:
    """(files, module) an interpreter's words name; nothing when the program itself stands in the words."""
    files, i, powershell = [], 0, "-encodedcommand" in inline
    while i < len(words):
        w = _powershell_option(words[i]) if powershell else words[i]
        low = w.lower()
        if low in inline or w in inline or len(inline) and not powershell and re.fullmatch(r"-[a-zA-Z]{1,6}", w) and "-" + w[-1] in inline:
            return files, ""
        if w in loads or low in loads:
            files += words[i + 1:i + 2]
            i += 2
        elif w.split("=", 1)[0] in loads and "=" in w:
            files.append(w.split("=", 1)[1])
            i += 1
        elif w == "-m" and ".py" not in values:
            return files, words[i + 1] if i + 1 < len(words) else ""
        elif w in values or low in values:
            i += 2
        elif low in ("-file", "-f", "/c", "/k", "run", "--") or w.startswith("-") and len(w) > 1:
            i += 1
        else:
            return [*files, w], ""
    return files, ""


def interpreter_of(cmd) -> tuple[list[str], tuple | None]:
    """(the words from the interpreter on, its row of _INTERPRETERS) of what a command starts, by itself or behind another program:
    uv run --with rich python3 x.py, npx tsx -e "...", cmd /c start node x.js. (its words, None) when there is none, when it only names one
    (which python3, brew install node), and when it starts it in a container or on another computer."""
    from .cmdread import _CONTAINER
    from .guard import _ONLY_NAMES

    words = [w.text for w in cmd.words]
    prog = cmd.program
    row = next((r for r in _INTERPRETERS if r[0].fullmatch(prog)), None)
    if row and prog != "cmd" or len(words) < 2 or words[1] == "in" or prog in _ONLY_NAMES or prog in _FAR or _CONTAINER.match(prog):  # for p in python3 node
        return words, row
    for n, w in enumerate(words[1:20], 1):
        if _ONLY_FETCHES.fullmatch(w):
            break
        name = w.replace("\\", "/").rsplit("/", 1)[-1]
        if _BEHIND.fullmatch(name) and not _BEFORE_A_VALUE.fullmatch(words[n - 1]) and not _ONLY_FETCHES.fullmatch("".join(words[n + 1:n + 2])):  # uv python install 3.12
            return _as_handed(prog, words[n:]), next(r for r in _INTERPRETERS if r[0].fullmatch(name))
    if (verb := _RUNS_A_FILE.get(prog)) is not None and (not verb or verb in words[1:4]):  # uv run --with rich x.py, not uv run ruff check x.py
        at = next((n for n, w in enumerate(words) if n and _ENDS.search(w)), 0)
        if at and (at == 1 or words[at - 1] == verb or words[at - 1].startswith("-") or words[at - 2].startswith("-")):
            return ["", *words[at:]], _INTERPRETERS[1 if prog in ("uv", "pipx", "coverage") else 2]
    return words, row


def _as_handed(starter: str, words: list[str]) -> list[str]:
    """Start-Process puts a blank between the things in its -ArgumentList, and the program takes that line apart again: -c, '"import os"' -> -c, import os."""
    if starter not in ("start-process", "saps") and not (starter == "start" and any(re.fullmatch(r"-a(?:rg\w*)?", w, re.I) or w[:1] == '"' for w in words[1:])):
        return words
    line = " ".join(w.rstrip(",") for w in words[1:] if not re.fullmatch(r"-a(?:rg\w*)?", w, re.I))
    return [words[0], *(m.group(1).replace('\\"', '"') if m.group(1) is not None else m.group() for m in re.finditer(r'"((?:[^"\\]|\\.)*)"|\S+', line[:40_000]))]


def _starts(cmd, line: list, k: int) -> list[tuple[str, str, str]]:
    """(name, language, folder) of the scripts one command starts."""
    if not cmd.words:
        return []
    words, row = interpreter_of(cmd)
    if row is None:
        return [(words[0], "", cmd.cwd)] if "/" in words[0] or "\\" in words[0] or re.search(r"\.(?:bat|cmd|ps1)$", words[0], re.I) else []
    _, kind, values, inline, loads = row
    files, module = _named_program(words[1:], values, inline, loads)
    out = [(name, kind, cmd.cwd) for name in files if kind != ".js" or "/" in name or "\\" in name or _ENDS.search(name)]  # not `bun test`, `deno task x`, -r dotenv/config
    if module and kind == ".py" and re.fullmatch(r"[A-Za-z_][\w.]*", module):
        base = module.replace(".", "/")
        out += [(guess, kind, cmd.cwd) for guess in (base + ".py", base + "/__main__.py") if os.path.isfile(on_disk(tidy(guess, cmd.cwd), cmd.cwd))]
    if not files and not module:  # the program comes in from a file or from the command before
        out += [(w.text, kind, cmd.cwd) for op, w in cmd.redirs if op.lstrip("0123456789") == "<"]
        before = line[k - 1] if k else None
        if before and before.program in ("cat", "head", "tail", "tac", "sed", "tr", "awk", "type", "get-content", "gc"):
            out += [(w.text, kind, before.cwd) for w in before.words[1:] if not w.text.startswith("-") and " " not in w.text]
    return out


# Programs that load the configuration, the tests or the code of the folder they are started in.
_PROJECT_TOOLS = lazy(r"jest|vitest|mocha|ava|tap|jasmine|karma|playwright|cypress|wdio|eslint|prettier|stylelint|biome|webpack|vite|rollup|rspack|rsbuild|parcel|tsup|unbuild|next|nuxt|nuxi|astro|remix|gatsby|svelte-kit|ng|vue-cli-service"
                      r"|react-scripts|expo|metro|storybook|start-storybook|turbo|nx|lerna|rush|gulp|grunt|babel|nodemon|pm2|concurrently|hardhat|truffle|flask|django-admin|uvicorn|gunicorn|hypercorn|daphne|celery|streamlit|gradio|chainlit|fastapi|scrapy"
                      r"|alembic|mypy|pylint|coverage|invoke|inv|fab|mkdocs|sphinx-build|sphinx-autobuild|jupyter|jupyter-lab|papermill|marimo|dvc|snakemake|scons|waf|bazel|bazelisk|buck2?|pants|please|phpunit|pest|artisan|phpstan|psalm|rspec|rails"
                      r"|jekyll|cucumber|guard|spring|cap|mix|lein|sbt|mill|stack|cabal|zig|swift|xcodebuild|pod|fastlane|flutter|dart|ant|gradle|terraform|tofu|terragrunt|ansible-playbook|packer|skaffold|tilt|act|wrangler|serverless|sst|cdk|pulumi"
                      r"|forge|anchor|earthly|dagger|air|goreleaser|cog|modal|devbox|devenv|zx|xmake|premake5|cmake|ctest|autoreconf|configure|r|rscript|lua|luarocks|busted|nimble|crystal|shards|opam|dune|rebar3|erl")


def runs_project(texts: list[str], cwd: str) -> bool:
    """Whether a command runs code or configuration out of the project."""
    for text in texts[:LIMIT]:
        for cmd, _, _ in script_of(text, cwd).each:
            words = _past_runner([w.text for w in cmd.words])
            prog = posixpath.basename(words[0].replace("\\", "/")).lower().removesuffix(".exe").removesuffix(".cmd") if words else ""
            if prog == "iex" and "-S" in words:  # the shell of Elixir with the project in it: in PowerShell iex runs a text
                return True
            if _PROJECT_TOOLS.fullmatch(prog) and not (len(words) == 2 and words[1] in ("--version", "-v", "-V", "--help", "-h", "version", "help")):
                return True
    return any(not outside(path, cwd) for path, _ in started_files(texts, cwd))


def started_files(texts: list[str], cwd: str) -> list[tuple[str, str]]:
    """(path, language) of the scripts a command starts: sh x.sh, python3 -u tool.py, ./run, . setup.env, cat x | sh, sh < x, node -r ./hook.js."""
    out: list[tuple[str, str]] = []
    for text in texts[:LIMIT]:
        for cmd, line, k in script_of(text, cwd).each:
            for name, kind, where in _starts(cmd, line, k) if len(out) < 8 else ():
                if not name or name in ("-", ".", "..") or re.search(r"[$`*?{(<>|]|://", name):
                    continue
                path = tidy(name, where)
                if not path.startswith(_SYSTEM) and all(path != p for p, _ in out):
                    out.append((path, kind))
    return out[:8]
