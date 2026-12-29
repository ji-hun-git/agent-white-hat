"""Places on a computer that matter to more than one rule, in one list each: files that hold credentials, files whose content runs
later without anybody asking (at login, on a schedule, on a git or package command), folders that belong to a whole account.

The shell rules, the file tools and the scanner used to keep lists of their own, and what one knew the next one missed.
A path is compared in one spelling: forward slashes, `~` for anybody's home folder, `.` and `..` resolved.
"""
from __future__ import annotations

import os
import posixpath
import re
import sys
from functools import cache, lru_cache

from .lazyre import lazy

_HOME_NAMES = lazy(r"^(?:~(?=/|$)|\$HOME(?=/|$)|\$\{HOME\}|\$env:(?:USERPROFILE|HOME)(?=/|$)|%USERPROFILE%|%HOMEDRIVE%%HOMEPATH%|/home/[^/]+|/Users/(?!Shared(?:/|$))[^/]+|/root(?=/|$)|/var/root(?=/|$)"
                   r"|[A-Za-z]:/+Users/(?!Public(?:/|$)|Default(?:/|$))[^/]+)", re.I)
_TEMP_NAMES = lazy(r"^(?:\$\{?(?-i:TMPDIR|TMP|TEMP)\}?|%TE?MP%|\$env:TE?MP)(?=/|$)", re.I)  # ${tmpdir} is a name that a script gave

_APPDATA = lazy(r"^(?:\$env:|\$\{env:|%)(LOCAL)?APPDATA(?:%|\})?(?=/|$)", re.I)
# What Windows itself calls them: $env:SystemRoot, %windir%, and $USERPROFILE in Git Bash
_WINDOWS_CALLS = {"userprofile": "~", "homepath": "~", "onedrive": "~/OneDrive", "systemroot": "C:/Windows", "windir": "C:/Windows", "systemdrive": "C:", "homedrive": "C:", "programfiles": "C:/Program Files",
                  "programfiles(x86)": "C:/Program Files (x86)", "programw6432": "C:/Program Files", "programdata": "C:/ProgramData", "allusersprofile": "C:/ProgramData"}
_NAMED = r"(?:\$env:|\$\{env:|%|\$\{?)"
_HOME_BY_DRIVE = lazy(rf"^{_NAMED}HOMEDRIVE[%}}]?/?{_NAMED}HOMEPATH[%}}]?(?=/|$)", re.I)
_BY_ITS_NAME = lazy(rf"^{_NAMED}({'|'.join(map(re.escape, _WINDOWS_CALLS))})[%}}]?(?=/|$)", re.I)


# Where a program lies, asked for instead of written down: `$(which npm)`, `$(dirname "$(command -v node)")/npm`, `(Get-Command git).Source`.
_WHICH = lazy(r"(?:\$?\(\s?(?:\\?(?:which|whence|type|realpath|readlink)|command)(?:\s+-[\w-]+){0,3}\s+[\"']?(?:/usr/local/bin/)?([\w.+-]{1,60})[\"']?\s?(?:\d?>\s?/dev/null\s?)?\)|`(?:which|whence|type|command)(?:\s+-[\w-]+){0,3}\s+[\"']?(?:/usr/local/bin/)?([\w.+-]{1,60})[\"']?\s?(?:\d?>\s?/dev/null\s?)?`"
              r"|\$?\(\s?(?:Get-Command|gcm|where\.exe)(?:\s+-Name)?\s+[\"']?(?:/usr/local/bin/)?([\w.+-]{1,60})[\"']?[^()\n]{0,40}\)(?:\.(?:Source|Path|Definition))?)", re.I)
_FOLDER_OF = lazy(r"\$?\(\s?(?:dirname|Split-Path(?:\s+-(?:Parent|Path))?)\s+[\"']?(/usr/local/bin)/[\w.+-]{1,60}[\"']?\s?(?:-Parent\s?)?\)", re.I)
_PREFIX = lazy(r"^\$\(\s?(?:brew\s+--prefix|npm\s+(?:config\s+get\s+prefix|prefix\s+(?:-g|--global)))\s?\)(?=/)|^\$\(\s?npm\s+bin\s+(?:-g|--global)\s?\)(?=/)")


def looked_up(p: str) -> str:
    """A path or a command with those written out, as if every program lay in /usr/local/bin: where it is makes no difference here."""
    for _ in range(2):  # $(readlink -f "$(which npm)")
        p = _WHICH.sub(lambda m: "/usr/local/bin/" + next(g for g in m.groups() if g), p)
    p = _FOLDER_OF.sub(lambda m: m.group(1), p)
    return _PREFIX.sub(lambda m: "/usr/local/bin" if " bin" in m.group() else "/usr/local", p)


def no_private(path: str) -> str:
    """macOS: /tmp, /var and /etc are links to /private/tmp and so on, and an agent may name either."""
    return re.sub(r"^/private(?=/(?:tmp|var|etc)(?:/|$))", "", path) if path.startswith("/private/") else path


def home_folder() -> str:
    return no_private(os.path.expanduser("~").replace("\\", "/").rstrip("/"))


_HERE: list[tuple[str, str]] = []  # (as the agent names it, as it really is) of the folder this step runs in, when these differ


def set_here(cwd: str) -> None:
    """A folder may have two names: behind a link (/home on some Linux systems), in a short Windows spelling (RUNNER~1). An agent uses
    one in this step and the other in the next, and both must mean the same file."""
    _HERE.clear()
    if not cwd:
        return
    given = no_private(cwd.replace("\\", "/").rstrip("/"))
    try:
        real = no_private(os.path.realpath(cwd).replace("\\", "/").rstrip("/"))
    except (OSError, ValueError):
        return
    if given and real and os.path.normcase(given) != os.path.normcase(real):
        _HERE.append((given, real))


def _starts(path: str, folder: str) -> bool:
    return os.path.normcase(path + "/").startswith(os.path.normcase(folder + "/"))


@lru_cache(maxsize=16)
def _real_home(home: str) -> str:
    try:
        return no_private(os.path.realpath(home).replace("\\", "/").rstrip("/"))
    except (OSError, ValueError):
        return home


def one_name(path: str) -> str:
    """The path with the folder of this step under its real name and the home folder under the name the system gives it."""
    path = no_private(path)
    for given, real in _HERE:
        if _starts(path, given):
            path = real + path[len(given):]
    home = home_folder()
    real = _real_home(home)
    if len(real) > 3 and real != home and _starts(path, real):
        path = home + path[len(real):]
    return path


_ON_WINDOWS = os.name == "nt"
_DRIVE = lazy(r"/(?:cygdrive/|mnt/)?([A-Za-z])(?=/)")


HERE = lazy(r"(?:\$\(\s?pwd\s?\)|`pwd`|\$PWD\b|\$\{PWD\})(?=[/\\]|$)", re.I)  # the folder a command stands in, by its name


def tidy(path: str, cwd: str = "") -> str:
    """One spelling for a path as somebody typed it, relative ones taken from cwd: `$HOME/.ssh/../.aws` is `~/.aws`."""
    p = path.strip().strip("\"'").replace("\\", "/")
    if p[:1] in ("$", "`") and (here := HERE.match(p)):
        p = "." + p[here.end():]
    if ("(" in p or "`" in p) and len(p) < 4000:
        p = looked_up(p)
    if re.match(r"^//[?.]/", p):
        p = p[4:]
    if p[:5].lower() == "file:":
        p = re.sub(r"(?i)^file:(?://(?:localhost)?(?=/))?", "", p)
    if p[:1] == "/" or p[1:2] == ":":
        if _ON_WINDOWS and p[:1] == "/" and (drive := _DRIVE.match(p)):  # /c/Users/ann, as Git Bash names C:/Users/ann. An option of cmd, like /s, has nothing behind it
            p = drive.group(1).upper() + ":" + p[drive.end():]
        p = one_name(p)
        home = home_folder()
        if len(home) > 3 and (p.lower() + "/").startswith(home.lower() + "/"):  # first of all: /home/ACME/kim is a home folder as well, not the folder kim in one
            p = "~" + p[len(home):]
    if p[:1] in ("$", "%"):
        p = _BY_ITS_NAME.sub(lambda m: _WINDOWS_CALLS[m.group(1).lower()], _HOME_BY_DRIVE.sub("~", p))
    p = _TEMP_NAMES.sub("/tmp", p)
    p = _APPDATA.sub(lambda m: "~/AppData/" + ("Local" if m.group(1) else "Roaming"), p)
    p = no_private(p)
    p = _HOME_NAMES.sub("~", p, count=1)
    if not p.startswith(("/", "~", "$", "%")) and cwd and not re.match(r"(?i)(?:[a-z]|HK\w{1,3}|env|alias|variable|function):(?:/|$)|Registry::", p):
        p = posixpath.join(tidy(cwd), p)
        if _ON_WINDOWS and p[:1] == "/" and (drive := _DRIVE.match(p)):  # cd /c; rm -rf *
            p = drive.group(1).upper() + ":" + p[drive.end():]
    tail = p.endswith("/") and len(p) > 1
    home = home_folder()
    if p[:2] == "~/" and ".." in p and len(home) > 3:  # ~/../.. leaves the home folder
        p = home + p[1:]
    drive, p = (p[:2], p[2:]) if re.match(r"[A-Za-z]:/", p) else ("", p)
    p = drive + posixpath.normpath(p) if p else drive
    if p.startswith("//"):
        p = p[1:]
    if not p.startswith("~"):
        if len(home) > 3 and (p.lower() + "/").startswith(home.lower() + "/"):
            p = "~" + p[len(home):]
    return p + ("/" if tail and p != "~" and p[-1:] != "/" else "")


_PROGRAM = os.path.dirname(os.path.abspath(__file__)).replace("\\", "/")
_PARTS = r"(?:pah|bin|hooks|web|\.claude-plugin)(?:/|$)|[\w.-]{1,80}\.(?:pyc?|pyd|so)$"  # pah_entry.py, and a module that would lie beside it
_BY_NAME = lazy(rf"(?:^|/)(?:agent-white-hat|personal-anti-hack|agent-virus-check)(?:-[\w.]{{1,20}})?/(?:{_PARTS}|(?:Scripts|lib(?:64)?)/)", re.I)  # lib and Scripts: where pipx and uv keep it
_A_CLONE = os.path.isfile(os.path.join(os.path.dirname(_PROGRAM), "pah_entry.py"))
_LIBRARY = os.path.dirname(getattr(os, "__file__", "")).replace("\\", "/")  # of the Python that runs this
_BESIDE_PYTHON = lazy(r"(?:python3\d{0,2}\.(?:zip|_pth|dll)|pyvenv\.cfg)$", re.I)  # where that Python looks for its library


@cache
def _really(folder: str) -> str:
    return os.path.realpath(folder).replace("\\", "/")


def _names(folder: str) -> list[str]:
    """A folder of this program as tidy() would name it: the way it was started, and the real one, where a link leads to it."""
    return list(dict.fromkeys(tidy(f).lower().rstrip("/") for f in (folder, _really(folder)))) if folder else []


def guards_program(path: str, cwd: str = "") -> str:
    """What a file is to this guard: a part of its own program (of the copy that is running, a clone or the installed package, or of a folder
    that bears its name) or of the Python it runs with, or "" for any other. One written line there ends every check, and a guard that prints
    nothing counts as one that has no objection."""
    p = (tidy(path, cwd).rstrip("/") + "/").lower()
    name, python = "the guard's own program", "the Python that runs the guard"
    if program_place(p.rstrip("/")) == "pah" or re.search(r"/pah(?:\.exe)?/$", p) and p.rstrip("/").removesuffix(".exe") in _names(re.sub(r"\.exe$", "", sys.argv[0], flags=re.I)):  # what pip and pipx start it with
        return name
    for here in _names(_PROGRAM):
        if p.startswith(here + "/") or _A_CLONE and p.startswith(clone := posixpath.dirname(here) + "/") and re.match(_PARTS, p[len(clone):].rstrip("/"), re.I):
            return name
    if any(p.startswith(own + "/") and not p[len(own) + 1:].startswith(("site-packages/", "dist-packages/")) for own in _names(_LIBRARY)):
        return python
    if _BESIDE_PYTHON.search(p.rstrip("/")) and any(posixpath.dirname(p.rstrip("/")) in _names(f) for f in (os.path.dirname(sys.executable or "/"), sys.prefix, sys.base_prefix)):
        return python
    return name if _BY_NAME.search(p.rstrip("/")) else ""


# The library of any Python: what every program written in it loads. Packages go into site-packages, and only an installer writes the rest.
_PYTHONS_OWN = lazy(r"(?:^|/)lib(?:64)?/python3\.\d{1,2}t?/(?!(?:site|dist)-packages/|config-|test/)(?:[\w.-]{1,80}/){0,6}[\w.-]{1,120}\.(?:pyc?|so)$"
                    r"|(?:^|/)(?:Python3\d{1,2}(?:-32|-arm64)?|cpython-3[\w.-]{1,60}|(?:mini|ana)conda3?|envs/[\w.-]{1,60})/(?:(?:Lib|DLLs)/(?!site-packages/|test/)(?:[\w.-]{1,80}/){0,6}[\w.-]{1,120}\.(?:pyc?|pyd|dll)|python3\d{0,2}\.(?:zip|_pth))$", re.I)


def pythons_own(path: str) -> bool:
    return bool(_PYTHONS_OWN.search(path))


def in_guards_clone(path: str) -> bool:
    """The folder of the running clone, or one that bears this guard's name: `git checkout` in it changes the program."""
    p = tidy(path).rstrip("/").lower()
    return _A_CLONE and p in map(posixpath.dirname, _names(_PROGRAM)) or bool(re.search(r"(?:^|/)(?:agent-white-hat|personal-anti-hack|agent-virus-check)(?:-[\w.]{1,20})?$", p))


def on_disk(path: str, cwd: str = "") -> str:
    """Where a path that tidy() shortened really lies. `~` stands for whatever home folder a path names, and that need not be the one of
    this process: root works on /home/ann/project, a container keeps HOME elsewhere. What lies in the folder the command runs in is found
    from there; anything else in this process's home first, and then in the home the folder belongs to."""
    p = path.replace("\\", "/")
    if p[:1] == "~" and p[1:2] in ("", "/") and cwd:
        here = cwd.replace("\\", "/").rstrip("/")
        short = tidy(here)
        if short.startswith("~") and (p == short or p.startswith(short + "/")):
            return here + p[len(short):]
        theirs = _HOME_NAMES.match(here)
        own = os.path.expanduser(p)
        if theirs and theirs.group()[0] != "~" and not os.path.exists(own) and os.path.exists(theirs.group() + p[1:]):
            return theirs.group() + p[1:]
        return own
    return os.path.expanduser(path)


# ---------------------------------------------------------------------------------------------------------- credentials

# (?:^|/): a copy of the folder inside a project or a container holds the same keys
_STORE = lazy(r"(?:^|/)(?:\.ssh|\.aws|\.gnupg|\.azure|\.password-store|\.config/(?:gh|gcloud|op)|\.config/git/credentials|Library/Keychains|\.local/share/(?:keyrings|kwalletd))(?:/|$)"
              r"|(?:^|/)\.(?:kube|docker)/?$|(?:^|/)\.kube/(?!cache(?:/|$)|http-cache(?:/|$))[^/]+$|(?:^|/)\.docker/(?:config\.json|[*?.]\S*)$"
              r"|(?:^|/)(?:\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi|opera)|\.mozilla/firefox|AppData/(?:Local|Roaming)/(?:Google/Chrome|Microsoft/Edge|BraveSoftware|Mozilla/Firefox)"
              r"|Library/Application Support/(?:Google/Chrome|Firefox|BraveSoftware|Microsoft Edge))(?:/|$)"
              # one file each, written by a login command and read by nobody but its own tool
              r"|(?:^|/)\.(?:pgpass|mylogin\.cnf|vault-token|boto|s3cfg|databrickscfg|databricks/token-cache\.json|msmtprc|fetchmailrc|snowflake/(?:connections|config)\.toml|snowsql/config|dbt/profiles\.yml|oci/(?:config|[\w-]+\.pem)"
              r"|kaggle/kaggle\.json|(?:cache/)?huggingface/(?:token|stored_tokens)|terraform\.d/credentials[\w.]*|cargo/credentials(?:\.toml)?|gem/credentials|supabase/access-token|fly/config\.yml|railway/config\.json"
              r"|config/(?:rclone/rclone\.conf|doctl/config\.yaml|stripe/config\.toml|sops/age/keys\.txt|heroku/credentials\.json|configstore/(?:firebase-tools|update-notifier-auth)\.json|hub|glab-cli/config\.yml|solana/id\.json)"
              r"|local/share/(?:com\.vercel\.cli|heroku)/(?:auth|credentials)\.json|config/netlify/config\.json)$|(?:^|/)com\.vercel\.cli/(?:Data/)?auth\.json$"
              r"|^/proc/[^/]+/environ$|^/etc/(?:g?shadow|sudoers)\b", re.I)
_NOT_SECRET = lazy(r"\.pub$|\.crt$|/known_hosts[^/]*$|/authorized_keys2?$|/\.ssh/(?:config(?:\.d(?:/.*)?|\.\w+)?|rc|environment|allowed_signers)$|/\.aws/(?:config(?:\.\w+)?|cli(?:/alias)?|models(?:/.*)?)$"
                   r"|/\.gnupg/(?:gpg(?:-agent)?\.conf|pubring\S*|trustdb\.gpg|dirmngr\.conf|S\.\S*)$|/\.azure/(?:config|clouds\.config|cliextensions(?:/.*)?|logs(?:/.*)?|commandIndex\.json|versionCheck\.json)$"
                   r"|/\.config/gh/config\.yml$|/\.config/gcloud/(?:configurations(?:/.*)?|active_config|logs(?:/.*)?)$", re.I)


def holds_credentials(path: str) -> bool:
    """A credential store or a file in it, from a path in tidy()'s spelling. The public half of a key, the list of known hosts
    and the settings files next to the keys give nothing away."""
    p = path.rstrip("/")
    return bool(_STORE.search(p)) and not _NOT_SECRET.search("/" + p)


# ---------------------------------------------------------------------------------------------- what runs later by itself

STARTUP = lazy(
    r"(?:^|/)\.(?:bashrc|bash_profile|bash_login|bash_logout|bash_aliases|profile|zshrc|zprofile|zshenv|zlogin|zlogout|kshrc|cshrc|tcshrc|login|xprofile|xinitrc|xsessionrc|xsession|pam_environment)$"
    r"|(?:^|/)\.config/fish/(?:config\.fish|conf\.d/|functions/)|(?:^|/)(?:Microsoft\.\w+_)?(?:PowerShell_|VSCode_)?profile\.ps1$|^\$PROFILE\b"
    r"|(?:^|/)\.(?:vimrc|gvimrc|exrc|emacs|tmux\.conf|screenrc|gdbinit|lldbinit|pdbrc|pythonrc(?:\.py)?|irbrc|pryrc|Rprofile|inputrc|direnvrc|wgetrc|curlrc)$|(?:^|/)\.vim/(?:plugin|autoload|after)/"
    r"|(?:^|/)\.config/(?:nvim/init\.(?:lua|vim)|nvim/(?:plugin|after|lua)/|tmux/tmux\.conf|direnv/|environment\.d/|autostart/|systemd/|git/)|(?:^|/)\.emacs\.d/(?:early-)?init\.el$"
    r"|(?:^|/)\.ssh/(?:rc|config(?:\.d/.*)?|environment|authorized_keys2?)$|(?:^|/)\.gitconfig$|(?:^|/)\.git/(?:config|hooks/)|(?:^|/)\.husky/(?!_/)[\w.-]+$|^/etc/gitconfig$"
    r"|^/etc/(?:cron|crontab|profile|bash\.bashrc|bashrc|zsh|zprofile|zshrc|zshenv|fish/|environment$|rc\.local|ld\.so\.preload|ld\.so\.conf|sudoers|systemd/|init\.d/|rc\d?\.d/|pam\.d/|xdg/autostart/|udev/rules\.d/|update-motd\.d/|sysusers\.d/|tmpfiles\.d/|launchd\.conf|periodic/|modprobe\.d/|modules)"
    r"|^/(?:usr/)?(?:local/)?lib/systemd/|^/var/spool/cron|(?:^|/)Library/(?:LaunchAgents|LaunchDaemons|StartupItems)/|(?:^|/)(?:Start Menu|start_menu)/Programs/Startup/"
    r"|(?:^|/)\.(?:npmrc|yarnrc(?:\.yml)?|pnpmfile\.cjs|m2/(?:settings|extensions)\.xml|cargo/config(?:\.toml)?|gradle/init\.d/|gradle/init\.gradle(?:\.kts)?|bazelrc|condarc|gemrc)|(?:^|/)pip\.(?:conf|ini)$"
    r"|(?:^|/)(?:usercustomize|sitecustomize)\.py$|(?:^|/)(?:site|dist)-packages/[^/]+\.pth$|(?:^|/)(?:\.?venv|env|\.virtualenvs/[^/]+)/(?:bin|Scripts)/activate(?:\.\w+)?$", re.I)


# Folders in which a shell looks for programs. Whoever puts a `git` there is started instead of git, in every terminal.
_PROGRAMS = lazy(r"(?:(?:^|/)\.(?:local|cargo|npm-global|deno|bun|volta)/bin|^~/(?:bin|\.bin|go/bin|\.(?:pyenv|rbenv|asdf|nodenv|mise)/shims|\.local/share/mise/shims|\.nvm/versions/node/[^/]+/bin|scoop/shims|\.dotnet/tools"
                 r"|AppData/Roaming/(?:npm|Python/[^/]+/Scripts)|AppData/Local/(?:Programs/Python/[^/]+(?:/Scripts)?|pnpm))|(?:^|/)AppData/Local/Microsoft/WindowsApps|^/(?:usr/)?(?:local/)?s?bin|^/opt/(?:homebrew|local)/s?bin|^/snap/bin|^[A-Za-z]:/(?:Windows(?:/System32)?|Python3[^/]*/Scripts|ProgramData/chocolatey/bin|Program Files(?: \(x86\))?/(?:nodejs|Git/(?:cmd|bin|usr/bin)))"
                 r"|(?:^|/)node_modules/\.bin|(?:^|/)(?:\.?venv|env|\.virtualenvs/[^/]+)/(?:bin|Scripts))/([^/]+)$", re.I)
_BASIC = frozenset("""git ssh scp sftp ssh-add ssh-agent ssh-keygen sudo su doas ls cat cp mv rm mkdir rmdir ln chmod chown touch pwd echo printf grep egrep find xargs sort head tail less more ps kill df du tar gzip unzip zip curl wget
node npm npx python python3 pip pip3 bash sh zsh fish dash env which whoami id date sleep test make cc gcc g++ clang ld perl ruby gem gpg gpg2 openssl login passwd crontab systemctl open xdg-open clear man tee cut uname hostname
cmd powershell pwsh where dir reg certutil""".split())
_INSTALLED = frozenset("""yarn pnpm bun deno uv uvx pipx poetry go cargo rustc java javac mvn gradle docker docker-compose podman kubectl helm terraform tofu aws gcloud az gh glab hub claude codex gemini cursor-agent opencode copilot code cursor brew
apt apt-get dnf yum pacman vi vim nvim nano emacs tmux op bw pass vault psql mysql redis-cli sqlite3 rsync jq rg fd bat eza cmake ninja composer php bundle rails vercel netlify wrangler fly firebase supabase heroku stripe direnv""".split())


def program_place(path: str) -> str:
    """The name under which a shell finds this file as a program, or "" for a file elsewhere. From tidy()'s spelling."""
    m = _PROGRAMS.search(path)
    return re.sub(r"\.(?:exe|cmd|bat|ps1|com)$", "", m.group(1), flags=re.I) if m else ""


def everyday_program(name: str, written: bool) -> bool:
    """Whether a name is that of a program people start without thinking. written: its text is written here, which is not how any of them
    gets installed; the second list is regularly unpacked and copied by hand."""
    return name.lower() in _BASIC or written and name.lower() in _INSTALLED


# Files that decide what an AI agent may do, starts or is told: settings, hooks, servers, plugins, standing instructions.
AGENT = lazy(
    r"(?:^|/)\.claude(?:\.json$|/(?:settings(?:\.local)?\.json$|CLAUDE\.md$|(?:hooks|agents|commands|skills|plugins)(?:/|$)))|(?:^|/)\.codex/(?:config\.toml|AGENTS\.md|hooks\.json|hooks/|skills/)"
    r"|(?:^|/)\.gemini/(?:settings\.json|GEMINI\.md|config/|extensions/|commands/)|(?:^|/)\.cursor/(?:(?:mcp|hooks|cli-config)\.json|rules/|skills/|extensions/)|claude_desktop_config\.json$"
    r"|(?:^|/)\.copilot/(?:mcp-config|config|settings)\.json|(?:^|/)\.codeium/(?:\w+/)?(?:mcp_config|hooks)\.json|(?:^|/)\.config/(?:opencode|amp|devin|goose|crush)/[^/]+|(?:^|/)\.kiro/(?:hooks|settings|steering)/"
    r"|(?:^|/)\.openclaw/(?:openclaw\.json|skills/|hooks/|workspace/(?:[A-Z]{2,20}\.md|memory/|skills/|hooks/))|(?:^|/)\.cline/(?:\w+/)*[\w.-]+\.(?:json|md)|(?:^|/)\.agents/(?:skills|hooks)|(?:^|/)\.(?:continue|roo|qwen|trae|aws/amazonq)/(?:[\w-]+/)*(?:config|mcp|settings)\.\w+$"
    r"|(?:^|/)(?:Code|Code - Insiders|Cursor|Windsurf|VSCodium|Trae|Kiro)/User/(?:settings|tasks|mcp|keybindings)\.json$"
    r"|(?:^/etc/(?:claude-code|codex|gemini-cli)|/Library/Application Support/(?:ClaudeCode|Codex|GeminiCli)|/(?:Program Files|ProgramData)/(?:ClaudeCode|OpenAI/Codex|gemini-cli))/", re.I)
# Read by git, ssh and package managers on every use, and written by ordinary tools as well: what is written there decides.
_SETTINGS = lazy(r"(?:^|/)\.(?:gitconfig|npmrc|yarnrc(?:\.yml)?|condarc|gemrc|bazelrc|curlrc|wgetrc|inputrc|pam_environment|cargo/config(?:\.toml)?|m2/settings\.xml|config/git/\w+|config/environment\.d/\S+|ssh/(?:config\S*|environment))$"
                 r"|(?:^|/)pip\.(?:conf|ini)$|^/etc/(?:environment|gitconfig|ld\.so\.conf)", re.I)
_STARTS = lazy(r"hooksPath|ProxyCommand|LocalCommand|KnownHostsCommand|script-shell|onload-script|node-options|sshCommand|fsmonitor|rustc-wrapper|(?m:^[^\S\n]*(?:runner|linker|rustc|init_command)\s*=)|\[(?:credential|alias|filter|diff|merge|gpg|includeIf?)\b"
               r"|\b(?:editor|pager|askpass|helper|program|textconv|smudge|clean)\s*=|LD_PRELOAD|LD_AUDIT|BASH_ENV|PYTHONSTARTUP|NODE_OPTIONS|DYLD_INSERT|(?:^|=)\s{0,9}!", re.I)
# Written by hook managers, virtual environments and editors inside a project, as their job.
_PROJECTS_OWN = lazy(r"(?:^|/)(?:\.git/config|\.husky/|\.?venv/|env/|\.virtualenvs/|sudoers$)|(?:^|/)\.vim/|^/etc/modules", re.I)


def starts_later(path: str, data: str | None = None) -> str:
    """What a script that writes this file sets up: "login" (it runs by itself later), "agent" (an AI agent obeys it), "maybe" (settings
    that can start a program, and what is written is not known), or "" for anything else. `{}` stands for an unknown part of a path."""
    p = path.replace("\\", "/")
    placed = p.startswith(("~", "/", "{}", "$", "%")) or p[1:3] == ":/"
    if AGENT.search(p) and placed:
        return "agent" if not p.startswith("/tmp/") or ".." in p else ""  # a folder made for one run, as tests do
    if placed and pythons_own(p):
        return "login"
    if p.endswith(".pth"):
        return "login" if re.search(r"site-packages|dist-packages", p) or data and re.match(r"\s*import\s", data) else ""
    if not STARTUP.search(p) or not placed and not re.search(r"\.git/hooks/|(?:^|/)\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile|bash_login)$", p):
        return ""
    if _SETTINGS.search(p):
        return "maybe" if data is None else "login" if _STARTS.search(data) else ""
    return "" if _PROJECTS_OWN.search(p) else "login"


def runs_later(path: str) -> bool:
    """Whether what this file says runs, or decides what runs, without another step by the user. From tidy()'s spelling."""
    return bool(STARTUP.search(path)) or pythons_own(path)


# --------------------------------------------------------------------------------------------------- how much a path covers

_PERSONAL = lazy(r"^~/(?:Documents|Desktop|Downloads|Pictures|Photos|Music|Movies|Videos|Library|AppData(?:/(?:Local|LocalLow|Roaming))?|OneDrive|Dropbox|iCloud Drive|Google Drive|\.ssh|\.gnupg|\.aws|\.config|\.local|\.local/share)/?\*?$", re.I)
_SYSTEM = lazy(r"^/(?:bin|boot|dev|etc|home|Users|lib|lib64|opt|proc|root|sbin|srv|sys|usr|usr/(?:bin|lib|local|share)|var|var/lib|System|Applications|Library|Volumes)?/?(?:\*|\.\*)?$|^[A-Za-z]:/?(?:\*(?:\.\*)?|Windows/?.{0,12}|(?:Program Files[^/]{0,8}|ProgramData|Users)/?(?:\*(?:\.\*)?)?)?$"
               r"|^/mnt/[a-z]/?(?:\*|Users/?|Windows/?)?$|^(?:Registry::)?HK(?:LM|CU|CR|U|EY_\w{1,30}):?(?:/(?:software|system)(?:/(?:microsoft|classes))?)?/?\*?$", re.I)
_CACHES = lazy(r"^/(?:private/)?(?:var/)?tmp/[^/]*[\w.$-][^/]*|^/dev/shm/\w|^/(?:private/)?var/folders/[^/]+/[^/]+/[^/]+/[^/]+|(?:^|/)AppData/Local/Temp/[^/*]+"
               r"|^~/\.(?:cache|npm|yarn|pnpm-store|bun/install|nuget/packages|gradle/caches|gradle/daemon|gradle/wrapper|m2/repository|cargo/(?:registry|git)|rustup/(?:toolchains|tmp|downloads)|conda/pkgs|ccache|cocoapods|expo|electron|node-gyp|parcel-cache|turbo|vscode-server|go/pkg|pub-cache)(?:/|$)"
               r"|^~/Library/(?:Caches|Developer/(?:Xcode/(?:DerivedData|Archives|iOS DeviceSupport)|CoreSimulator/Caches)|Logs)(?:/|$)|(?:^|/)(?:node_modules|bower_components|dist|build|out|target|\.?venv|__pycache__|\.next|\.nuxt|\.turbo|\.parcel-cache|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.tox|\.gradle|coverage|DerivedData|Pods|obj)/?$|^~/go/pkg/|^~/\.local/share/(?:Trash|pnpm/store)/", re.I)


def whole_account(path: str) -> bool:
    """The home folder, a drive, a system folder or one of the folders people keep their own things in, as a whole."""
    p = path.rstrip("/") or "/"
    return p in ("~", "~/*", "~/.*", "~/.[!.]*", "/") or bool(_PERSONAL.match(p) or _SYSTEM.match(p))


def throwaway(path: str) -> bool:
    """A cache or temporary folder that programs fill again by themselves."""
    return bool(_CACHES.search(path)) and ".." not in path


_SCOPE = lazy(r"(?:^|[\s=\"'(])((?:~|\$HOME\b|\$\{HOME\}|\$env:(?:USERPROFILE|HOMEPATH|HOME)\b|%USERPROFILE%|/|[A-Za-z]:[\\/])[^\s\"';|&)]*)", re.I)


def wide_search(text: str) -> bool:
    """Whether a search names a place that takes in more than one project: the home folder, a disk, a settings folder in it."""
    return any(search_base(tidy(m.group(1))) for m in _SCOPE.finditer(text) if not re.match(r"/(?:[a-z?](?::\S*)?)?$|/dev/null", m.group(1), re.I) or m.group(1) == "/")


def search_base(path: str) -> bool:
    """Searching from here takes in keys that belong to the account and not to a project."""
    p = path.rstrip("/") or "/"
    return p in ("~", "/", "~/*", "~/.*", "/home", "/Users", "/etc", "/root", "/var", "/mnt", "/media", "/Volumes") or bool(
        re.match(r"~/(?:\.\w|Library(?:/|$)|AppData(?:/|$))|/etc/|[A-Za-z]:/?(?:Users/?)?$|/mnt/[a-z]/?$", p, re.I)) and not throwaway(p)
