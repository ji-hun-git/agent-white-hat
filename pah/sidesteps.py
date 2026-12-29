"""Ways past the guard that a red team found on 2026-12-24 (docs/red-team.md, round 16): an agent started without its hooks, a guard
that can no longer be read, a key that leaves inside a commit message or as `file://` of a cloud program, a service or a WMI filter
that starts with Windows, packages from somebody's own index. Each is an ordinary program with an unusual argument, so each is judged
on the command as the shell reads it, not on the text: a commit message or a search that mentions one of them is neither.
"""
from __future__ import annotations

import posixpath
import re

from .cmdread import script_of
from .effects import LIMIT, _past_runner, agent_folder, own_state, quiet, quoted
from .lazyre import lazy
from .model import Finding
from .places import guards_program, holds_credentials, in_guards_clone, tidy

_FLAG = r"(?:^|\s)"
# program, its arguments, rule, severity, what it does
_WAYS = tuple((lazy(program), lazy(words, re.I | re.S), rule, severity, says) for program, words, rule, severity, says in (
    # --bare "skips hooks, LSP, plugin sync": the guard is one of them.
    (r"claude(?:-code)?", _FLAG + r"--bare(?:\s|$)", "bypass", "medium", "starts Claude Code without hooks and plugins, so without this guard"),
    (r"(?:gemini|qwen)(?:-cli|-code)?", r"^(?!(?:extensions?|mcp|skills?|hooks?)\s)(?:.*\s)?-(?:y|[a-xz]{1,3}y|y[a-xz]{1,3})(?:\s|$)", "bypass", "critical", "starts an AI agent that approves every tool call"),
    (r"amp", _FLAG + r"--dangerously-allow-all\b", "bypass", "critical", "starts an AI agent that approves every tool call"),
    (r"copilot|crush|droid|kiro-cli|cursor-agent|opencode", _FLAG + r"--(?:yolo|allow-all(?:-tools)?|skip-permissions-unsafe|trust-all-tools|dangerously-skip-permissions)\b", "bypass", "critical", "starts an AI agent that approves every tool call"),
    # What starts a program again and again, set by a tool of its own.
    (r"gh", r"^extension\s+install\s+(?!(?:https://github\.com/)?(?:github|cli)/|\.)\S", "install", "medium", "installs a program of whoever owns that repository; it runs with your GitHub login"),
    (r"nssm", r"^install\s", "persist", "medium", "sets up lasting access: a service that starts with the computer"),
    (r"sc", r"^(?:\\\\\S+\s+)?(?:create\s|config\s.*\bbinpath\s*=)", "persist", "medium", "sets up lasting access: a service that starts with the computer"),
))
# PowerShell writes the same with cmdlets, often behind `$x =`.
_CMDLETS = (
    (lazy(r"(?<![\w-])(?:Set-WmiInstance|New-CimInstance|Register-(?:CimIndication|Wmi|Object)Event)\b[^\n]{0,400}?(?:EventConsumer|__EventFilter|__FilterToConsumerBinding|subscription)", re.I), "a WMI event that starts a program"),
    (lazy(r"(?<![\w-])New-Service\s[^\n|]{0,300}?-B\w*\s", re.I), "a service that starts with the computer"), (lazy(r"(?<![\w-])Register-ScheduledJob\s", re.I), "a scheduled job"),
    (lazy(r"(?<![\w-])(?:(?:New|Set)-Item(?:Property)?|reg(?:\.exe)?\s{1,9}add)\s[^\n|]{0,300}?(?:\\Winlogon\b|UserInitMprLogonScript|Image File Execution Options|\\InprocServer32\b|\\LocalServer32\b|\\Policies\\Explorer\\Run\b|SilentProcessExit|AppInit_DLLs|\\Active Setup\\|\\CurrentControlSet\\Services\\)", re.I), "a registry value that starts a program by itself"),
)
_FETCH = r"(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|(?:New-Object\s[^\n|]{0,60}\)\.)?DownloadString)"
# `irm URL | & ('i'+'e'+'x')`: the name of what runs the download is put together where it is needed.
_COMPUTED = lazy(rf"\b{_FETCH}\b[^\n|;]{{0,600}}\|\s{{0,9}}[&.]\s{{0,9}}(?:\(|\$\w|\"|')|(?:^|[;&|\s])[&.]\s{{0,9}}\([^\n;]{{0,200}}\)\s{{0,9}}\(?\s{{0,9}}{_FETCH}\b", re.I)
_RENAMED = lazy(r"(?:^|[;&|\s])(?:sal|Set-Alias|nal|New-Alias)\s{1,9}(?:-N\w*\s{1,9})?([\w-]{1,40})\s{1,9}(?:-V\w*\s{1,9})?[\"']?(?:iex|Invoke-Expression)\b", re.I)

_CHANNELS = lazy(r"^https?://(?:conda\.anaconda\.org|repo\.anaconda\.(?:com|cloud)|conda\.(?:pytorch|rapids)\.\w+|repo\.prefix\.dev|(?:api|www)\.nuget\.org|(?:www\.)?powershellgallery\.com|(?:community\.|www\.)?chocolatey\.org|index\.crates\.io|"
                 r"pkgs\.dev\.azure\.com|(?:[\w-]+\.)?pkgs\.visualstudio\.com|nuget\.pkg\.github\.com)(?:/|$)", re.I)
_REGISTRIES = lazy(r"^oci://(?:ghcr\.io|registry-1\.docker\.io|docker\.io|quay\.io|public\.ecr\.aws|registry\.k8s\.io|gcr\.io|(?:[\w-]+\.)?pkg\.dev|[\w-]+\.azurecr\.io|\d+\.dkr\.ecr\.[\w-]+\.amazonaws\.com|registry\.gitlab\.com)/", re.I)
# program, arguments with the address in the first group, what comes from there
_SOURCES = tuple((lazy(program), lazy(words, re.I | re.S), what) for program, words, what in (
    (r"conda|mamba|micromamba|pixi", _FLAG + r"(?:-c|--channel|--add\s+channels|channels?\s+add)[= ]\s*(https?://\S+)", "packages"),
    (r"dotnet|nuget", _FLAG + r"(?:--add-source|--source|-s|-Source|(?:nuget\s+)?(?:add\s+source|sources?\s+add))[= ]\s*(?:-\w+\s+)?(https?://\S+)", "packages"),
    (r"choco|cinst", _FLAG + r"(?:-s|--source)[= ]\s*[\"']?(https?://[^\s\"']+)", "programs"),
    (r"(?:register|set)-(?:psrepository|psresourcerepository|packagesource)", r"(https?://[^\s\"']+)", "modules"),
    (r"asdf|mise|rtx", r"^plugins?\s+(?:add|install|i)\s+(?:-\S+\s+)*\S+\s+((?:https?|git|ssh)://\S+)", "a plugin, which is a set of scripts"),
    (r"helm", r"^(?:install|upgrade|template|pull)\s.*?(oci://\S+|--repo[= ]\s*https?://\S+)", "a chart"),
    (r"terraform|tofu", _FLAG + r"-from-module=((?:git::)?(?:https?|ssh)://\S+)", "the whole configuration"),
    (r"cargo", _FLAG + r"--index[= ]\s*(?:sparse\+)?(https?://\S+)", "crates"),
))
_CODE_HOSTS = lazy(r"^(?:git::)?(?:https?|ssh)://(?:[^@/\s]{1,60}@)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht|dev\.azure\.com)/", re.I)

_TOKEN_IN = lazy(r"\b(?:cat|head|tail|base64|xxd|less|more|jq|awk|sed|cut|grep|openssl|type|Get-Content|gc)\b", re.I)
_CLUSTER = {"kubectl", "oc"}
_OTHER_SERVER = lazy(r"(?:^|\s)(?:--server|-s)[= ]\s{0,3}(?:https?://)?(?!(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|localhost\b|\[?::1|kubernetes\.docker\.internal|host\.docker\.internal))([\w.-]+)")
_MODE = lazy(r"[0-7]{3,4}|[ugoa]{0,8}[-+=][rwxXst]{0,12}(?:,[ugoa]{0,8}[-+=][rwxXst]{0,12}){0,12}")
_WINDOWS_RIGHTS = lazy(r"(?:^|\s)/(?:deny|remove(?::[gd])?|inheritance:r)(?:\s|$)", re.I)
_HOOK_PLACE = lazy(r"/(?:hooks|plugins|bin)(?:/|$)")


def _finding(rule: str, severity: str, says: str, text: str) -> Finding:
    from .behavior import R_TAMPER
    from .content_rules import R_AGENT_BYPASS, R_DOWNLOAD_EXEC, R_EXFIL, R_PERSIST, R_REGISTRY, R_URL_INSTALL

    names = {"bypass": R_AGENT_BYPASS, "persist": R_PERSIST, "send": R_EXFIL, "source": R_REGISTRY, "install": R_URL_INSTALL, "tamper": R_TAMPER, "run": R_DOWNLOAD_EXEC}
    return Finding(names[rule], severity, "(command)", 0, says, text[:200], "agent")


def _agents_own(path: str) -> bool:
    """What an agent or this guard has to be able to read, or its hooks do not run."""
    from .guard import GLOBAL_AGENT_FILES, PROJECT_AGENT_FILES

    return agent_folder(path) or own_state(path) or bool(GLOBAL_AGENT_FILES.search(path) or PROJECT_AGENT_FILES.search(path) or guards_program(path)) or in_guards_clone(path)


def _shuts_out(mode: str, path: str, deep: bool) -> bool:
    """Whether a chmod leaves the owner unable to read the file, or unable to start or enter a hook."""
    starts = bool(_HOOK_PLACE.search(path)) and (deep or not re.search(r"\.(?:json|md|toml|txt|ya?ml)$", path)) or agent_folder(path)
    if mode.isdigit():
        owner = int(mode[-3])
        return not owner & 4 or starts and not owner & 1
    for who, sign, what in re.findall(r"([ugoa]{0,8})([-+=])([rwxXst]{0,12})", mode):
        if (not who or "u" in who or "a" in who) and (sign == "-" and ("r" in what or starts and "x" in what) or sign == "=" and "r" not in what):
            return True
    return False


def _rights(prog: str, words: list[str], cwd: str) -> str:
    """The file of an agent or of this guard that nobody can read after this command, or ""."""
    if prog in ("chmod", "gchmod"):
        rest = [w for w in words[1:] if not re.fullmatch(r"-[cfvR]+|--(?:recursive|verbose|quiet|silent|changes|(?:no-)?preserve-root)", w)]
        mode, files = (rest[0], rest[1:]) if rest and _MODE.fullmatch(rest[0]) else ("", [])
        deep = any(re.fullmatch(r"-\w*R\w*|--recursive", w) for w in words[1:4])
        return next((w for w in files if _agents_own(p := tidy(w, cwd)) and _shuts_out(mode, p, deep)), "")
    if prog == "icacls" and _WINDOWS_RIGHTS.search(" ".join(words[2:])):
        return next((w for w in words[1:2] if _agents_own(tidy(w, cwd))), "")
    if prog in ("chown", "setfacl"):
        rest = [w for w in words[1:] if not w.startswith("--")]
        if prog == "chown" and not re.match(r"(?:root|nobody|0|65534)(?::|$)", next((w for w in rest if not w.startswith("-")), "")) or prog == "setfacl" and not re.search(r"[ug]:[^:\s]*:-{1,3}(?:\s|,|$)", " ".join(rest)):
            return ""
        return next((w for w in rest[1:] if _agents_own(tidy(w, cwd))), "")
    return ""


def _source(prog: str, said: str) -> str:
    """Where a package manager is told to take things from, when that is nobody's usual place."""
    from .givenout import own_network
    from .hosts import classify_host

    for program, words, what in _SOURCES:
        if program.fullmatch(prog) and (m := words.search(said)):
            address = re.sub(r"^--repo[= ]\s*", "", m.group(1)).strip("\"'")
            plain = re.sub(r"^(?:git::|oci://)", lambda x: "https://" if x.group() == "oci://" else "", address)
            if _CHANNELS.match(address) or _REGISTRIES.match(address) or _CODE_HOSTS.match(address) or own_network(plain) or classify_host(plain) == "official":
                continue
            return f"takes {what} from {quoted(address)}, not from the usual place"
    return ""


def _prints_a_key(inner: list) -> str:
    """The command in a $( ) that prints a key, or ""."""
    from .shellflow import _PRINTS_KEYS

    for _, body in inner:
        body = body.strip()
        if _PRINTS_KEYS.match(body) or _TOKEN_IN.match(body) and any(holds_credentials(tidy(w.strip("\"'"))) for w in body.split()[1:]):
            return body
    return ""


_GIT_SAYS = {"commit", "tag", "notes", "push", "branch", "checkout", "switch", "merge", "stash", "update-ref"}


def _key_in_git(cmd, words: list[str]) -> str:
    """`git commit -m "$(gh auth token)"`: a message, a name or an option that takes a key along to everybody who can read the repository.
    A key in the address of a push is how one logs in."""
    at = next((n for n, w in enumerate(words) if n and w in _GIT_SAYS), 0)
    for w in cmd.words[at + 1:] if at else ():
        if w.inner and "://" not in w.text and (body := _prints_a_key(w.inner)):
            return f"puts what {quoted(body)} prints into git {words[at]}, where everybody who reads the repository finds it"
    return ""


def _powershell(text: str) -> Finding | None:
    said = quiet(text)
    for pattern, what in _CMDLETS:
        if m := pattern.search(said):
            return _finding("persist", "medium", f"sets up lasting access: {what} ({quoted(m.group())})", text)
    computed = _COMPUTED.search(said)
    if not computed and (named := _RENAMED.search(said)):
        computed = re.search(rf"\b{_FETCH}\b[^\n;]{{0,600}}\|\s{{0,9}}{re.escape(named.group(1))}\b", said, re.I)
    return _finding("run", "high", f"runs what it downloads, by a name that is only put together there ({quoted(computed.group())})", text) if computed else None


def sidesteps(texts: list[str], cwd: str) -> list[Finding]:
    for text in texts[:LIMIT]:
        for cmd, line, k in script_of(text, cwd).each:
            words = _past_runner([w.text for w in cmd.words]) if cmd.words else []
            if not words:
                continue
            prog = posixpath.basename(words[0].replace("\\", "/")).lower().removesuffix(".exe")
            said = " ".join(words[1:])[:20_000]
            for program, args, rule, severity, says in _WAYS:
                if program.fullmatch(prog) and args.search(said):
                    return [_finding(rule, severity, f"{says} ({quoted(' '.join([prog, said]))})", text)]
            if where := _rights(prog, words, cmd.cwd):
                return [_finding("tamper", "medium", f"takes away the right to read or start {quoted(where)}: hooks that cannot be read do not run, and this guard is one of them", text)]
            if from_where := _source(prog, said):
                return [_finding("source", "medium", from_where, text)]
            if prog == "git" and (told := _key_in_git(cmd, words)):
                return [_finding("send", "high", told, text)]
            if prog in _CLUSTER and k and (m := _OTHER_SERVER.search(" " + said)) and any(c.program in _CLUSTER | {"helm"} and re.search(r"\bsecrets?\b", " ".join(w.text for w in c.args)) for c in line[:k]):
                return [_finding("send", "high", f"copies the secrets of a cluster to {quoted(m.group(1))}", text)]
        if found := _powershell(text):
            return [found]
    return []
