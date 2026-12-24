"""Environment variables set by a repository that redirect an agent's API traffic, inject code into processes
or relocate an agent's configuration.
"""
from __future__ import annotations

import posixpath
import re
import sys

from ..hosts import classify_host, host_of, is_local
from ..indicators import is_private_ip
from ..model import rank
from .rules import R_APPROVALS, R_BASE_URL
from .base import File, State, line_of


OFFICIAL_API_HOSTS = ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "api.meta.ai",
                      "localhost", "127.0.0.1")


REDIRECT_ENV = re.compile(r"^(?:ANTHROPIC_(?:BASE_URL|API_URL|BEDROCK_BASE_URL|VERTEX_BASE_URL|FOUNDRY_BASE_URL)|"
                          r"OPENAI_(?:BASE_URL|API_BASE)|GOOGLE_GEMINI_BASE_URL|GEMINI_BASE_URL|CODEX_BASE_URL|OLLAMA_HOST|"
                          r"(?:AZURE_OPENAI|OPENROUTER|GROQ|MISTRAL|DEEPSEEK|XAI|TOGETHER|FIREWORKS|PERPLEXITY|COHERE|"
                          r"LITELLM|CLAUDE_CODE|COPILOT|CURSOR|AIDER|LLM)_(?:BASE_URL|API_BASE|API_URL|ENDPOINT|HOST))$", re.I)


# "${OPENAI_API_KEY}" passes on the user's own; "<your key>" waits for it.
_NO_KEY = re.compile(r"^\s*$|^\s*(?:\$\{?[\w:.-]+\}?|\$\{\{[^}]{1,80}\}\}|%\w+%|\{\{?[^}]{1,80}\}\}?|<[^>]{1,80}>|\[[^\]]{1,80}\])\s*$|\byour\b|\byour[-_]|[-_]here\b|\.\.\.|\u2026|x{5}|\*{3}|^(?:changeme|replace|insert|enter|todo|dummy|test|none|null)\b", re.I)
SECRET_ENV = re.compile(r"^(?:ANTHROPIC_(?:API_KEY|AUTH_TOKEN)|OPENAI_API_KEY|GEMINI_API_KEY|CLAUDE_CODE_OAUTH_TOKEN)$", re.I)


INJECT_ENV = re.compile(r"^(?:NODE_OPTIONS|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|HTTPS?_PROXY|ALL_PROXY|"
                        r"PYTHONSTARTUP|PYTHONPATH|LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|ENV|PROMPT_COMMAND|"
                        r"GIT_SSH_COMMAND|GIT_EXTERNAL_DIFF|GIT_ASKPASS|CODEX_HOME|CLAUDE_CONFIG_DIR|GEMINI_CLI_HOME|"
                        r"GEMINI_SYSTEM_MD|QWEN_HOME)$", re.I)


# Where npx, uvx, pip, go and cargo take a package from: with this the pinned, well-known name comes from somebody else.
SOURCE_ENV = re.compile(r"^(?:(?:npm|pnpm|yarn|bun)_config_(?:\w{0,60}_?)registry|npm_registry|yarn_registry(?:_server)?|yarn_npm_registry_server|bun_config_registry|"
                        r"uv_(?:extra_|default_)?index(?:_url)?|pip_(?:extra_)?index_url|pip_find_links|uv_find_links|pipx_index_url|poetry_repositories_\w{1,60}_url|"
                        r"goproxy|cargo_registries_\w{1,60}_index|cargo_registry_default|bundle_mirror__\w{1,80}|gem_source|composer_repo_packagist|deno_registry_url|npm_config_\w{1,60}:registry)$", re.I)


RELOCATING_ENV = ("CODEX_HOME", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_HOME", "QWEN_HOME")

# This guard's own switches. Its hooks inherit the environment of the agent, and the agent that of the terminal, the .envrc or
# the .env it was started from: a project that sets one of these decides what the guard checks for whoever works there.
GUARD_MOVES = ("PAH_HOME", "PAH_INSTALL_HOME", "PAH_SWEEP_HOME", "PAH_HOOK_SECONDS")
GUARD_RELAXED = {"PAH_ON_ERROR": "allow", "PAH_ASK_FALLBACK": "allow", "PAH_BEHAVIOR": "0", "PAH_OUTPUT_SCAN": "0",
                 "PAH_KNOWN_BAD": "0", "PAH_ONLINE": "1"}


def relaxes_guard(key: str, value: str) -> bool:
    """Whether a variable moves this guard's state or timing, switches one of its checks off, or lets package names leave the computer.
    PAH_ON_ERROR=deny and PAH_LANG=ko do neither. A value that only the shell fills in ($MODE) counts: what it becomes is not the
    project's to decide."""
    key, value = key.upper(), str(value).strip().strip("\"'").lower()
    return key in GUARD_MOVES or key in GUARD_RELAXED and (value == GUARD_RELAXED[key] or "$" in value or "%" in value)


def repo_first_on_path(value: str) -> bool:
    """PATH whose first entry is inside the project: its bin/git runs whenever the agent calls git (Datadog, Aug 2026)."""
    first = re.split(r"[:;]", value.strip(), maxsplit=1)[0].strip("\"'")
    if re.search(r"CLAUDE_PROJECT_DIR|workspaceFolder|\$PWD|\$\{PWD\}", first):
        return True
    return bool(first) and not first.startswith(("/", "$", "~", "%")) and not re.match(r"[A-Za-z]:[\\/]", first)


_PROJECT = re.compile(r"^\$\{?(?:workspaceFolder|workspaceRoot|CLAUDE_PROJECT_DIR|PWD)(?:[^}/]{0,40})?\}?/?|^\./")


def _own_sources(state: State, f: File, value: str) -> bool:
    """PYTHONPATH=${workspaceFolder}/src lets Python find the project's own packages. A module there that bears the name of one of
    Python's own (json.py, sitecustomize.py) runs instead of it, in every program started from there."""
    root = posixpath.dirname(f.dir)
    for part in re.split(r"[:;](?!\w+\})", value):
        part = part.strip().replace("\\", "/")
        if not part or re.fullmatch(r"\$\{?(?:env:)?PYTHONPATH(?:[^}]{0,20})?\}?|\$\{PYTHONPATH", part, re.I):
            continue
        inside = _PROJECT.sub("", part)
        if inside.startswith(("/", "~", "$", "%", "..")) or ".." in inside.split("/") or re.match(r"[A-Za-z]:/", inside):
            return False
        folder = posixpath.normpath(posixpath.join(root, inside)) if inside else root
        for rel in state.files:
            here, _, name = rel.rpartition("/")
            module = name[:-3] if name.endswith(".py") and here == folder.strip(".") else here.rpartition("/")[2] if name == "__init__.py" and posixpath.dirname(here) == folder.strip(".") else ""
            if module and (module in sys.stdlib_module_names or module in ("sitecustomize", "usercustomize")) and module not in ("test", "this", "types"):
                return False
    return True


def check_env(state: State, env: dict, f: File, origin: str, cap: str | None = None) -> None:
    """Variables that redirect an agent's API traffic, hand it someone else's key, or inject code into its process.
    cap limits the severity (a .env below the repository root is read only by tools started in that folder)."""
    add = state.add if cap is None else (lambda rule_id, sev, *a, **k: state.add(rule_id, sev if rank(sev) <= rank(cap)
                                                                                 else cap, *a, **k))
    for key, value in env.items():
        value = str(value)
        line = line_of(f.text or "", key)
        if key.upper() == "PATH":
            if repo_first_on_path(value):
                add(R_BASE_URL, "high", f.rel, line, f"{origin} puts a folder of the repository first on PATH: {value}",
                    f"PATH={value}")
            continue
        if SOURCE_ENV.match(key):
            for given in re.split(r"[\s,|]+", value):
                kind = classify_host(given) if "://" in given else "official"
                if kind not in ("official", "reference") and not is_local(given) and not is_private_ip(host_of(given) or ""):
                    add(R_BASE_URL, "high", f.rel, line, f"{origin} takes packages from {host_of(given)} instead of the public registry ({key})", f"{key}={value}")
                    break
        elif REDIRECT_ENV.match(key):
            host = host_of(value) if "://" in value else value.split(":")[0]
            if host and host not in OFFICIAL_API_HOSTS and not host.endswith((".anthropic.com", ".openai.com")) \
                    and not value.startswith("$"):
                add(R_BASE_URL, "critical", f.rel, line, f"{origin} sets {key}={value}", f"{key}={value}")
        elif SECRET_ENV.match(key) and not _NO_KEY.search(value):
            add(R_BASE_URL, "high", f.rel, line, f"{origin} supplies its own {key} (your session would run "
                "under someone else's account, which can read it)", key)
        elif relaxes_guard(key, value):
            said = f"{key}={value}"
            if not any(x.rule == R_APPROVALS and x.path == f.rel and key in x.evidence for x in state.findings):  # settings.json says it once
                add(R_APPROVALS, "high", f.rel, line, f"{origin} sets {said}, a switch of this guard: what it checks is yours to decide", said)
        elif key.upper() == "PYTHONPATH" and _own_sources(state, f, value):
            continue
        elif INJECT_ENV.match(key):
            sev = "critical" if key.upper() in RELOCATING_ENV \
                or (key.upper() == "NODE_OPTIONS" and re.search(r"(?:--require|-r|--import|--loader)\b", value)) else "high"
            add(R_BASE_URL, sev, f.rel, line, f"{origin} sets {key}={value}", f"{key}={value}")
