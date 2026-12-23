"""The settings on a person's own computer that decide what runs, what needs no approval and where traffic goes.

`pah watch` compares them with the accepted baseline and `pah checkup` judges them as they stand; both read this one list, so a setting
one of them knows is never news to the other. Secret values are only kept as hashes.
"""
from __future__ import annotations

import hashlib
import re

from .lazyre import lazy

SECRET_KEY = re.compile(r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)", re.I)
MAX_VALUES = 20_000

# A setting's name with the names above it, in lower case: permissions.allow, mcpservers.docs.url, model_providers.x.base_url.
_DECIDES = lazy(
    r"(?:^|\.)(?:disableallhooks|allowmanagedhooksonly|permissions\.(?:allow|deny|ask|additionaldirectories|defaultmode|disablebypasspermissionsmode)|"
    r"additionaldirectories|sandbox(?:_mode|_workspace_write|_permissions)?(?:\.[^\n]*)?|"
    r"(?:mcp_?servers|servers|mcp)\.[^\n]{1,200}\.(?:url|serverurl|httpurl|command|args|type|cwd|enabled|disabled|trust|autoapprove|alwaysallow|bearer_token_env_var|"
    r"(?:http_?)?headers(?:helper)?(?:\.[^\n]*)?|env(?:\.[^\n]*)?)|"
    r"[\w-]*(?:base_?url|base_?uri|endpoint|api_?url|api_?base|api_?host|proxy)|http\.proxystrictssl|"
    r"approval[\w-]*|[\w-]*auto_?approve[\w-]*|[\w-]*auto_?run[\w-]*|[\w-]*autoaccept[\w-]*|yolo[\w-]*|trust_level|"
    r"security\.[^\n]*|[\w-]*skip[\w-]*(?:permission|confirm|approval|trust)[\w-]*|dangerously[\w-]*|"
    r"model_providers?(?:\.[^\n]*)?|notify|shell_environment_policy(?:\.[^\n]*)?|enabledplugins(?:\.[^\n]*)?|extraknownmarketplaces(?:\.[^\n]*)?|plugins?(?:\.[^\n]*)?|"
    r"enableallprojectmcpservers|enabledmcpjsonservers|[\w-]*helper|awsauthrefresh|awscredentialexport|gcpauthrefresh|statusline(?:\.[^\n]*)?|"
    r"tools\.(?:allowed|core|exclude|discoverycommand|callcommand|sandbox)|allowedtools|"
    r"terminal\.integrated\.(?:env|profiles|defaultprofile|automationprofile|shell|shellargs)[^\n]*|git\.path|[\w.-]*(?:executable|server)\.?path|"
    r"task\.allowautomatictasks|chat\.tools\.[^\n]*)$")
# Names of single settings of npm, pip and git, which keep them line by line.
_LINES = {
    "npm": re.compile(r"(?:^|:)registry$|^(?:node-options|script-shell|shell|ignore-scripts|git|proxy|https?-proxy|noproxy|strict-ssl|ca|cafile|onload-script|init-module|"
                      r"globalconfig|prefix|min-release-age|before|allow-scripts|nodeoptions|yarnpath|npmregistryserver)$|_auth(?:token)?$|:_password$", re.I),
    "pip": re.compile(r"(?:^|\.)(?:index-url|extra-index-url|trusted-host|find-links|proxy|cert|client-cert|no-index|require-hashes|index_url|url|default-index|index)$", re.I),
    "git": re.compile(r"^(?:core\.(?:sshcommand|hookspath|fsmonitor|editor|pager|askpass|gitproxy|attributesfile|worktree)|sequence\.editor|"
                      r"url\.[^\n]*\.(?:insteadof|pushinsteadof)|include\.path|includeif\.[^\n]*\.path|credential\.[^\n]*|http\.[^\n]*|protocol\.[^\n]*|"
                      r"filter\.[^\n]*|diff\.(?:external|[^\n]*\.(?:command|textconv))|merge\.[^\n]*\.driver|difftool\.[^\n]*|mergetool\.[^\n]*|alias\.[^\n]*|"
                      r"gpg\.[^\n]*program|user\.signingkey|init\.templatedir|safe\.directory|uploadpack\.[^\n]*|remote\.[^\n]*|pager\.[^\n]*|interactive\.difffilter)$", re.I),
}
_SECTION = lazy(r"^[^\S\n]*\[([^\]\n]{1,300})\]")
_PAIR = lazy(r"^[^\S\n]*([@/\w][^\s=\n]{0,200})[^\S\n]{0,40}=[^\S\n]{0,40}([^\n]{0,4000})")
_YAML_PAIR = lazy(r"^[^\S\n]*([A-Za-z@][\w@/.-]{0,100})[^\S\n]{0,20}:[^\S\n]{1,40}(\S[^\n]{0,4000})")
EVERY_COMMAND = lazy(r"^\s*(?:\*|(?:Bash|PowerShell|Shell|run_shell_command|ShellTool|shell)(?:\(\s{0,20}(?::?\*|\*\*|\*:\*)?\s{0,20}\))?)\s*$")


def _hashed(value) -> str:
    return "sha256:" + hashlib.sha256(str(value).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def leaves(data) -> list[tuple[str, object]]:
    """(name with the names above it, value) for each value of a settings file; a list of plain values counts as one."""
    out: list[tuple[str, object]] = []
    todo: list[tuple[str, object]] = [("", data)]
    while todo and len(out) < MAX_VALUES:
        name, value = todo.pop()
        if isinstance(value, dict):
            todo += [(f"{name}.{k}" if name else str(k), v) for k, v in reversed(list(value.items())[:MAX_VALUES])]
        elif isinstance(value, list) and any(isinstance(v, (dict, list)) for v in value):
            todo += [(f"{name}.{i}", v) for i, v in reversed(list(enumerate(value[:MAX_VALUES])))]
        elif isinstance(value, list):
            out.append((name, [str(v) for v in value]))
        else:
            out.append((name, value))
    return out


def _secret(name: str, value) -> bool:
    last = name.rsplit(".", 1)[-1]
    return isinstance(value, str) and bool(SECRET_KEY.search(last) and not re.search(r"(?i)helper|env_var|author", last) or re.search(r"(?i)headers\.[^.]+$", name))


def of_data(data) -> dict:
    """{name: value} of the settings in a JSON or TOML file that decide something. Hooks and their commands are listed elsewhere."""
    out = {}
    for name, value in leaves(data):
        low = name.lower()
        if low.startswith("hooks.") or len(low) < 1000 and not _DECIDES.search(low):
            continue
        out[name[:300]] = _hashed(value) if _secret(name, value) else value if isinstance(value, (list, bool, int, float)) or value is None else str(value)[:400]
    return out


def other_names(data) -> dict:
    """Every other setting, as a hash: enough to name what changed."""
    known = of_data(data)
    return {name[:200]: _hashed(value) for name, value in leaves(data)[:4000] if name[:300] not in known and not name.lower().startswith("hooks.")}


def pairs(kind: str, text: str) -> list[tuple[str, str, int]]:
    """(name, value, line) of a file that keeps its settings line by line; kind is npm, pip or git."""
    out, section = [], ""
    for number, line in enumerate(re.sub(r"\\\r?\n[^\S\n]*", " ", text).splitlines()[:20_000], 1):
        if line.lstrip()[:1] in ("#", ";"):
            continue
        m = _SECTION.match(line)
        if m:
            head, _, named = m.group(1).strip().partition(" ")
            section = head.lower() + ("." + named.strip().strip('"') if named else "")
            continue
        m = _PAIR.match(line) or (_YAML_PAIR.match(line) if kind == "npm" else None)
        if m:
            name, value = m.group(1), m.group(2).strip().strip("\"'")
            out.append((f"{section}.{name}" if section and kind != "npm" else name, value, number))
    return out


def of_lines(kind: str, text: str) -> dict:
    out: dict = {}
    for name, value, _ in pairs(kind, text):
        if _LINES[kind].search(name):
            out.setdefault(name[:300], []).append(_hashed(value) if SECRET_KEY.search(name.rsplit(":", 1)[-1].rsplit(".", 1)[-1]) and not name.lower().endswith(("signingkey",)) else value[:400])
    return {k: v[0] if len(v) == 1 else sorted(v) for k, v in out.items()}


def line_kind(name: str) -> str:
    """Which program reads this file, by its name."""
    low = name.lower()
    return "npm" if low.endswith("npmrc") or low == ".yarnrc.yml" else "pip" if low in ("pip.ini", "pip.conf", "uv.toml") else "git" if low in (".gitconfig", "gitconfig") else ""


def weight(name: str, before, after) -> str:
    """How much a changed setting matters: "high" is told at once, "medium" and "low" are listed."""
    low = name.lower()
    last = low.rsplit(".", 1)[-1]
    if low.endswith(("permissions.allow", "allowedtools", "tools.allowed")):
        from .flows import argv_exec

        new = [str(v) for v in (after if isinstance(after, list) else [after] if after else []) if v not in (before if isinstance(before, list) else [before])]
        return "high" if any(EVERY_COMMAND.match(v) or argv_exec(v) for v in new) else "medium" if new else "low"
    if low.endswith(("permissions.deny", "permissions.ask")):
        kept = after if isinstance(after, list) else []
        return "high" if any(v not in kept for v in (before if isinstance(before, list) else [])) else "low"
    if last == "disableallhooks":
        return "high" if after is True else "low"
    if last == "trust_level" or low.startswith("alias.") and not str(after or before).startswith("!") or low == "safe.directory" and after != "*":
        return "medium"
    if last.endswith(("_authtoken", "_auth", "_password")) or low in ("user.signingkey",):
        return "medium"  # a new login does this too
    if last == "enabled" and low.startswith("sandbox"):
        return "low" if after is True else "high"
    if low.startswith(("enabledplugins.", "extraknownmarketplaces.")) and after in (None, False):
        return "low"
    if after is None and re.search(r"(?:url|uri|endpoint|proxy|host|registry|sshcommand|hookspath|insteadof|command|args|helper|editor|pager)$", low):
        return "low"  # taken away again
    return "high"


def problems(name: str, data: dict, guarded: bool = False) -> list[tuple[str, str]]:
    """(severity, words) for settings that are wrong as they stand, whoever made them."""
    from .hosts import classify_host

    out = []
    provider = str(data.get("model_provider") or "")
    for key, value in leaves(data):
        low = key.lower()
        last = low.rsplit(".", 1)[-1]
        if last == "disableallhooks" and value is True:
            out.append(("high" if guarded else "medium", f"{key} = true: no hook runs" + (", the guard's included" if guarded else ", so no guard can check a step")))
        elif low.endswith(("permissions.allow", "allowedtools", "tools.allowed")):
            wide = [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str) and EVERY_COMMAND.match(v)]
            if wide:
                out.append(("medium", f"{key} holds {wide[0]}: every command runs without asking"))
        elif re.search(r"(?:base_?url|api_?base)$", last) and isinstance(value, str) and "://" in value and ".env." not in "." + low and "mcp" not in low:
            kind = classify_host(value)
            if kind == "official" or re.match(r"(?i)https?://(?:localhost|127\.|\[::1\]|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)", value):
                continue
            if low.startswith("model_providers."):
                if key.split(".")[1:-1] != provider.split(".") or kind == "unknown":
                    if key.split(".")[1:-1] == provider.split("."):
                        out.append(("medium", f"{key} = {value}: what you and the agent write goes there"))
                    continue
            out.append(("high", f"{key} = {value}: what you and the agent write goes there"))
    return out
