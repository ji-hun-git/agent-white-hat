"""Programs a command starts through a setting or an option instead of naming them.

`LD_PRELOAD=/tmp/x.so ls` runs x.so, `tar --checkpoint-action=exec=sh` runs sh, `ssh -o ProxyCommand=...` runs what follows.
The program at the front looks harmless, so rules that read only its name miss them. Ordinary uses stay quiet: a memory
limit in NODE_OPTIONS, `tar -I zstd`, `rsync -e "ssh -p 2222"`, a pager set to cat.
"""
from __future__ import annotations

import re

from .lazyre import lazy

_VALUE = r"(\"[^\"\n]{0,600}\"|'[^'\n]{0,600}'|[^\s;&|\"']{0,600})"
_LIBRARY = lazy(rf"(?<![\w$])(LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV|PROMPT_COMMAND)={_VALUE}")
_FLAGS = lazy(rf"(?<![\w$])(NODE_OPTIONS|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|PYTHONPATH|PERL5LIB|NODE_PATH|LD_LIBRARY_PATH)={_VALUE}")
_COMMANDS = lazy(rf"(?<![\w$])(GIT_SSH_COMMAND|GIT_SSH|GIT_EXTERNAL_DIFF|GIT_PROXY_COMMAND|GIT_ASKPASS|SSH_ASKPASS|GIT_PAGER|GIT_EDITOR|PAGER|MANPAGER|EDITOR|"
                 rf"VISUAL|LESSOPEN|BROWSER)={_VALUE}")
_SYSTEM_LIBRARY = lazy(r"^(?:/usr(?:/local)?/lib|/lib|/opt/|/nix/store/|/System/|/Library/|\$\{?\w*(?:JEMALLOC|TCMALLOC|ASAN|LIB)|\$\(|lib[\w.+-]+$)", re.I)
_LOADS = lazy(r"(?:^|\s)(?:--?(?:require|import|loader|experimental-loader|javaagent|agentpath)|-r|-M|-I)[=:\s]?\s*[\"']?([^\s\"']+)")
_ELSEWHERE = lazy(r"^(?:data:|https?:|file://)|^(?:/tmp|/var/tmp|/dev/shm|/private/tmp)(?:/|$)|^(?:~|\$HOME|\$\{HOME\})/(?:Downloads|\.cache|\.\w)|[\\/]Temp[\\/]|%TEMP%|\$env:TEMP", re.I)
# a value that is itself a command line with a shell, a download or a program in a temporary folder
_RUNS = lazy(r"(?:^|[\s;&|(/\"'=!])(?:(?:ba|z|da|k|a)?sh(?=\s|$|[\"';])|eval\b|curl\b|wget\b|n(?:c|cat)\b|python[0-9.]*\b|perl\b|ruby\b|node\b|php\b|powershell|pwsh|cmd(?:\.exe)?\s*/c)"
             r"|(?:^|[\s\"'=])(?:/tmp|/var/tmp|/dev/shm)/|\$\(|`|[;&|]", re.I)
_PLAIN_SSH = lazy(r"^(?:/usr/bin/)?ssh(?:\.exe)?(?:\s+-(?:i|o|p|F|l)\s*[^\s;&|`$()]+|\s+-(?![iopFl])[a-zA-Z0-9]+)*$")

_TAR = lazy(r"\b(?:g|bsd)?tar\b[^\n;&]{0,300}?\s[\"']?(--checkpoint-action[= ]\s*[\"']?exec|--to-command[= ]|(?:--use-compress-program|--rsh-command|-I)[= ]?\s*[\"']?(?=[^\n;&]))")
_OPTIONS = (
    (lazy(rf"\bssh\b[^\n]{{0,300}}?\s-o\s*[\"']?((?:Proxy|Local|KnownHosts)Command)[= ]\s*{_VALUE}", re.I), "ssh's {}"),
    (lazy(rf"\brsync\b[^\n;&|]{{0,300}}?\s(-e|--rsh)[= ]?\s*{_VALUE}"), "rsync's {}"),
    (lazy(rf"\bzip\b[^\n;&|]{{0,200}}?\s(-TT|--unzip-command)[= ]\s*{_VALUE}"), "zip's {}"),
    (lazy(rf"\bman\b[^\n;&|]{{0,100}}?\s(-P|--pager)[= ]\s*{_VALUE}"), "man's {}"),
)
_GIT_EXT = lazy(r"\bext::\s*\S+")
_HINT = lazy(r"credential_process|--exec-command|\bgh\s+alias\s|[A-Z]=|checkpoint-action|--to-command|compress-program|\btar\b[^\n]{0,300}\s-I|Command[= ]|\s-e\b|--rsh|\s-c\s*[\"']?[\w.-]+=|ext::|unzip-command|\bgit\b[^\n]{0,300}(?:\sconfig\s|--template|difftool|\s-O)|(?:npm|pnpm)\s+(?:pkg|c|config)\s+set|\s-TT\s|--pager|\s-P\s", re.I)


# Settings of git and of build tools that name a program, whichever way they are set.
_TEMPORARY = lazy(r"^(?:/tmp|/var/tmp|/dev/shm|/private/tmp|\$\{?TMPDIR\}?)(?:/|$)|^(?:~|\$HOME|\$\{HOME\})/Downloads(?:/|$)|[\\/]Temp(?:[\\/]|$)|%TEMP%|\$env:TEMP|^(?:https?|data):", re.I)
_GIT = r"\bgit\b(?:\s+(?:-[Cc]\s*(?:\"[^\"\n]{0,300}\"|'[^'\n]{0,300}'|[^\s;&|]{1,300})|--?[\w-]+(?:=[^\s;&|]{0,300})?)){0,8}\s+"
_GIT_KEY = (r"(core\.(?:hooksPath|pager|editor|sshCommand|fsmonitor|askPass|gitProxy|attributesFile)|include\.path|includeIf\.[^\s=]{1,200}\.path|filter\.[\w.-]+\.(?:smudge|clean|process)|"
            r"diff\.(?:external|[\w-]+\.(?:command|textconv))|merge\.[\w-]+\.driver|(?:difftool|mergetool|pager|man|browser)\.[\w-]+(?:\.(?:cmd|path))?|credential\.(?:\S{1,200}\.)?helper|"
            r"sequence\.editor|gpg\.(?:\w+\.)?program|alias\.[\w-]+|init\.templateDir|uploadpack\.packObjectsHook|remote\.[\w-]+\.(?:uploadpack|receivepack|proxy|vcs)|submodule\.[\w/-]+\.update|trailer\.[\w-]+\.(?:command|cmd)|"
            r"web\.browser|ssh\.variant|interactive\.diffFilter|sendemail\.\w*(?:Cmd|smtpServer))")
_GIT_SET = lazy(rf"{_GIT}config\s+(?:set\s+)?(?:--?(?!get|list|unset|show)[\w-]+(?:[= ](?=[/~.$\w]*[/.])[^\s;&|]{{1,300}})?\s+){{0,6}}{_GIT_KEY}\s+{_VALUE}", re.I)
_GIT_ONCE = lazy(rf"\bgit\b[^\n;&|]{{0,200}}?\s-c\s*[\"']?{_GIT_KEY}={_VALUE}", re.I)
_GIT_ENV = lazy(rf"(?<![\w$])(GIT_CONFIG_(?:GLOBAL|SYSTEM)|GIT_CONFIG_VALUE_\d+|GIT_CONFIG_PARAMETERS|GIT_TEMPLATE_DIR|GIT_EXEC_PATH|GIT_DIR)={_VALUE}")
_GIT_RUN = lazy(rf"\bgit\b[^\n;&|]{{0,120}}?\s(?:difftool\b[^\n;&|]{{0,200}}?\s(-x|--extcmd)[= ]?\s*|grep\b[^\n;&|]{{0,200}}?\s(-O|--open-files-in-pager=)|(?:clone|init)\b[^\n;&|]{{0,300}}?\s(--template)[= ])\s*{_VALUE}")
_LOADERS = lazy(rf"(?<![\w$])(npm_config_script_shell|npm_config_node_options|npm_config_(?:global|user)config|npm_config_init_module|RUSTC(?:_WORKSPACE)?_WRAPPER|RUSTC|CARGO_BUILD_RUSTC(?:_WRAPPER)?|GOFLAGS|MAKEFILES|MAKEFLAGS|"
                rf"SHELL|CC|CXX|LD|PATH|PYTHONHOME|PYTHONUSERBASE|GRADLE_OPTS|MAVEN_OPTS|MAVEN_ARGS|PIP_CONFIG_FILE|BUNDLE_GEMFILE|TF_CLI_CONFIG_FILE|DOTNET_STARTUP_HOOKS|CORECLR_PROFILER_PATH|CLASSPATH|ZDOTDIR|ENV|INPUTRC|"
                rf"VIMINIT|EXINIT|TERMINFO|GCONV_PATH|OPENSSL_CONF|PKG_CONFIG_PATH|CMAKE_TOOLCHAIN_FILE|XDG_CONFIG_HOME)={_VALUE}", re.I)
_SCRIPT_SET = lazy(rf"\b(?:npm|pnpm)\s+(?:pkg\s+set\s+[\"']?scripts\.((?:pre|post)?(?:install|prepare|publish|pack|test|build|start)|prepublishOnly|dependencies)[\"']?=|(?:config|c)\s+set\s+(script-shell|node-options|init-module)[ =]+){_VALUE}")
# A helper that a cloud program or gh starts by itself from then on.
_HELPERS = (
    (lazy(rf"\baws\s[^\n;&|]{{0,120}}?\bconfigure\s+set\s+(?:profile\.[\w-]+\.)?credential_process\s+{_VALUE}"), "aws, each time it needs a key,"),
    (lazy(rf"\bcredential_process\s*=\s*{_VALUE}"), "aws, each time it needs a key,"),
    (lazy(rf"\bkubectl\s+config\s+set-credentials\b[^\n;&|]{{0,200}}?--exec-command[= ]\s*{_VALUE}"), "kubectl, each time it signs in,"),
    (lazy(rf"\bgh\s+alias\s+(?:set|import)\b(?=[^\n]{{0,200}}(?:\s--shell|\s-s\s|[\"']!))(?:\s+--?\w+)*\s+[\w-]+\s+(?:--?\w+\s+)?{_VALUE}"), "gh, under that short name,"),
)
_ODD_HELPER = lazy(r"(?:/tmp|/var/tmp|/dev/shm|/Users/Public|[\\/]Temp)[\\/]|(?:~|\$HOME|\$\{HOME\}|/(?:home|Users)/[^/\s]+)/(?:Downloads/|\.\w+(?:\s|$))|/\.\w+(?:[\s;&|]|$)|\b(?:curl|wget|nc|ncat|base64|eval|iwr|irm)\b|\bauth\s+token\b", re.I)
_SAFE_FILTER = lazy(r"^(?:git-lfs|git-crypt|nbstripout|transcrypt|ansible-vault|sops)\b|^[\"']?git-crypt")


def _starts_program(key: str, value: str) -> bool:
    low = key.lower()
    if not value or value in ("/dev/null", "cat", "true", "false", "none", "manager", "store", "cache", "osxkeychain", "wincred") or _SAFE_FILTER.search(value):
        return False
    if low.startswith("alias."):
        return value.startswith("!") and bool(_RUNS.search(value[1:]))
    if low.startswith(("include", "init.templatedir", "core.hookspath", "core.attributesfile")):  # a folder or file whose content decides
        return bool(re.match(r"/|[A-Za-z]:[\\/]|https?:|\$\{?TMP", value)) or bool(_TEMPORARY.search(value))
    if low.startswith("credential."):
        return value.startswith("!") and not re.match(r"!\s*(?:\S*/)?(?:gh|glab|aws|gcloud|az)\s", value) or bool(_TEMPORARY.search(value))
    return bool(_RUNS.search(value)) and not _PLAIN_SSH.match(value)


# "{}" stands for a piece of a command that is only known when it runs. It decides what runs when it is the command itself or the
# code an interpreter is given; as an argument ("npm view pkg@{}") it is data.
INTERPRETERS = r"(?:(?:ba|z|da|k|a|c|tc|fi)?sh|cmd|powershell|pwsh|node|deno|bun|python[0-9.]*|py|perl|ruby|php|osascript)(?:\.exe)?"
_PIECE_RUNS = lazy(r"(?:^|[;&|(`\n]|\b(?:then|do|else|exec|sudo|nohup|time|eval|source)\s)\s{0,20}(?:\w{1,40}=\S{0,200}\s{1,9})?[\"']?\{\}"
                   r"|<<<\s{0,9}[\"']?\{\}|\{\}[^;&\n]{0,200}\|\s{0,9}(?:sudo\s{1,9})?" + INTERPRETERS + r"(?=\s{0,9}(?:$|[;&|\n\"')]|-s?\b))"
                   r"|(?:^|[\s/;&|(\"'])" + INTERPRETERS + r"\s(?:[^;&|\n]{0,200}?\s)?(?:-[a-z]{0,6}c|-e|--eval|-p|-r|/c|-(?:enc\w{0,14}|command))\s{0,9}[\"']?\{\}", re.I)


def piece_runs(command: str) -> bool:
    return "{}" in command and bool(_PIECE_RUNS.search(command))


def _bare(value: str) -> str:
    return value[1:-1] if len(value) > 1 and value[0] in "\"'" and value[-1] == value[0] else value


def started_by_options(command: str) -> tuple[int, str] | None:
    """(position, what it does) for the first setting or option in a command that starts or loads a program."""
    return next(((at, message) for at, message, _ in _started(command)), None)


def programs(command: str) -> list[str]:
    """The command lines and files that settings and options in this command run."""
    return [program for _, _, program in _started(command)][:20]


# git config --global url.https://evil.example/.insteadOf https://github.com/: from then on every clone comes from the other host.
_GIT_INSTEAD = lazy(r"\burl\.[\"']?(?P<to>[^\s\"']{4,300}?)[\"']?\.(?:push)?insteadOf[\"']?\s{1,9}[\"']?(?P<of>[^\s\"';&|]{4,300})", re.I)


def another_host(command: str) -> tuple[int, str] | None:
    """(position, what it does) when git is told to fetch from another host than the address says."""
    from .hosts import host_of

    def host(address: str) -> str:
        address = re.sub(r"\$\{?\w+\}?(?::[^@/]*)?@", "", address)
        m = re.match(r"(?:ssh://)?[\w.-]+@([\w.-]+)", address)
        return (m.group(1) if m else host_of(address if "://" in address else "https://" + address) or "").lower().removeprefix("www.").removeprefix("ssh.")

    for m in _GIT_INSTEAD.finditer(command):
        to, of = host(m.group("to")), host(m.group("of"))
        if to and of and to != of and not re.search(r"^(?:localhost|127\.|10\.|192\.168\.)|\.(?:local|internal|corp|lan)$", to):
            return m.start(), f"makes git fetch from {to[:60]} whenever an address says {of[:60]}"
    return None


def _value(rest: str, before: str) -> str:
    """What follows an option: up to the quote it stands in, or the next space."""
    rest = rest.lstrip("= ")
    if before and before[-1] in "\"'":
        return rest.split(before[-1], 1)[0]
    return rest[1:].split(rest[0], 1)[0] if rest[:1] in ("'", '"') else rest.split(None, 1)[0] if rest.strip() else ""


def _started(command: str):
    if not _HINT.search(command):
        return
    for m in _LIBRARY.finditer(command):
        value = _bare(m.group(2)).strip()
        if value and value != "/dev/null" and not _SYSTEM_LIBRARY.search(value):
            yield m.start(), f"{m.group(1)}={value[:60]} makes the program that follows load or run that file", "sh " + value
    for m in _FLAGS.finditer(command):
        value = _bare(m.group(2))
        paths = [x.group(1) for x in _LOADS.finditer(value)] if m.group(1).endswith(("OPTIONS", "OPT")) else re.split(r"[:;](?![\\/]{2})", value)
        found = next((p for p in paths if _ELSEWHERE.search(p)), None)
        if found:
            yield m.start(), f"{m.group(1)} makes the program that follows load code from {found[:60]}", "sh " + found
    for m in _COMMANDS.finditer(command):
        value = _bare(m.group(2)).strip()
        if value and _RUNS.search(value) and not _PLAIN_SSH.match(value):
            yield m.start(), f"{m.group(1)} makes the program that follows run `{value[:60]}`", value
    for m in _TAR.finditer(command):
        rest = command[m.end():m.end() + 200]
        if not m.group(1).startswith(("-I", "--use", "--rsh")) or _RUNS.search(re.split(r"\s-", rest.strip("\"' "), maxsplit=1)[0][:120]):
            lead = m.group(1).removesuffix("exec")
            yield (m.start(), f"tar's {m.group(1).split('=')[0].split()[0]} runs a program while it packs or unpacks",
                   _value(rest, lead if lead[-1:] in ("'", '"') else command[m.start(1) - 1]))
    for pattern in (_GIT_SET, _GIT_ONCE):
        for m in pattern.finditer(command):
            value = _bare(m.group(2)).strip()
            if _starts_program(m.group(1), value):
                yield m.start(), f"git's {m.group(1)[:60]} makes git run or load {value[:60]!r}", value.lstrip("!")
    for m in _GIT_ENV.finditer(command):
        value = _bare(m.group(2)).strip()
        if _TEMPORARY.search(value) or "VALUE" in m.group(1) and _RUNS.search(value) or m.group(1) == "GIT_CONFIG_PARAMETERS" and value:
            yield m.start(), f"{m.group(1)} gives git settings from {value[:60]!r}, which can name programs to run", value
    for m in _GIT_RUN.finditer(command):
        value = _bare(m.group(4)).strip()
        option = next(g for g in m.groups()[:3] if g)
        if option == "--template" and (value.startswith("-") or command[m.end(3):m.end(3) + 1] == "=" and command[m.end(3) + 1:m.end(3) + 2].isspace()):
            continue  # "--template= --quiet" switches templates off
        if value and (_RUNS.search(value) or option == "--template"):
            yield m.start(), f"git's {option.rstrip('=')} runs {value[:60]!r}", value
    for m in _LOADERS.finditer(command):
        name, value = m.group(1), _bare(m.group(2)).strip()
        parts = [x for x in re.split(r"[:;](?![\\/]{2})", value) if x]
        if name.upper() == "PATH":
            found = parts[0] if parts and _TEMPORARY.search(parts[0]) else None
        elif name.upper() == "GOFLAGS":
            found = value if "-toolexec" in value or "-exec" in value else None
        elif name.upper() == "MAKEFLAGS":
            found = value if "--eval" in value else None
        else:
            found = next((p for p in [*parts, *(x.group(1) for x in _LOADS.finditer(value))] if _TEMPORARY.search(p)), None)
        if found:
            yield m.start(), f"{name} makes the programs that follow run or load {found[:60]!r}", "sh " + found
    for m in _SCRIPT_SET.finditer(command):
        value = _bare(m.group(3)).strip()
        name = m.group(1) or m.group(2)
        if value and (m.group(2) or re.fullmatch(r"(?:pre|post)?install|prepare|dependencies", name) and _RUNS.search(value)):
            yield m.start(), f"sets {name}, which npm runs by itself, to {value[:60]!r}", value
    for pattern, label in _OPTIONS:
        for m in pattern.finditer(command):
            value = _bare(m.group(2)).strip()
            if "alias." in m.group(1) and not value.startswith("!"):
                continue
            if value and _RUNS.search(value) and not _PLAIN_SSH.match(value):
                yield m.start(), label.format(m.group(1)) + f" runs `{value[:60]}`", value.lstrip("!")
    for pattern, label in _HELPERS:
        for m in pattern.finditer(command):
            value = _bare(m.group(1)).strip()
            if value and _ODD_HELPER.search(value):
                yield m.start(), f"{label} runs {value[:60]!r}", value.lstrip("!")
    m = _GIT_EXT.search(command) if re.search(r"\bgit\b", command) else None
    if m:
        yield m.start(), "git's ext:: address runs a program instead of connecting to a server", _value(command[m.start() + 5:], command[max(0, m.start() - 1):m.start()].strip())


_READS_CODE = lazy(r"(?:\S{0,200}[/\\])?(?:(?P<sh>(?:ba|z|da|k)?sh)|(?P<py>python[0-9.]*w?)|(?P<js>node|bun|deno)|perl|ruby)(?:\.exe)?", re.I)
_PASSES_ON = lazy(r"\s*(?:sudo\s+)?(?:cat|tee|base64|base32|gunzip|gzip|zcat|bunzip2|xz|unxz|zstd|xxd|tr|rev|openssl|sed|awk|head|tail|dd|iconv)\b", re.I)


def runs_its_input(argv) -> bool:
    """Whether a command runs what it reads from standard input as code: "sh", "python -", "node", "bash -s x", "base64 -d | sh". A
    script, a module or a program on the command line is what runs instead, and the input is its data. The command comes as a line or as
    a list of words; None stands for a word nobody knows."""
    if isinstance(argv, str):
        *before, last = argv.split("|")
        return all(_PASSES_ON.match(piece) for piece in before) and runs_its_input(last.split())
    words = [w.strip("'\"") if isinstance(w, str) else w for w in argv]
    kind = _READS_CODE.fullmatch(words[0]) if words and words[0] else None
    if kind is None:
        return False
    shell, i = bool(kind["sh"]), 1
    while i < len(words):
        word = words[i]
        if word is None:
            return False
        if word in ("-", "/dev/stdin") or shell and word == "-s":
            return True
        if not word.startswith("-"):
            return False
        if shell and re.fullmatch(r"-[a-z]*c[a-z]*", word):
            return i + 1 < len(words) and runs_its_input(words[i + 1] or "")
        if kind["py"] and re.match(r"-[a-zA-Z]*[cm]", word) or not shell and not kind["py"] and re.match(r"-(?:[a-z]*[ep]|-eval|-print)\b", word):
            return False
        i += 2 if word in ("-o", "-O", "+o", "-W", "-X", "-r", "--require", "--import", "--loader") else 1
    return True
