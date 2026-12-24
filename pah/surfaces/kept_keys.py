"""Keys that stay behind in an agent's settings. "Always allow" writes the whole command into .claude/settings.local.json, with the
token somebody pasted into it, and an MCP entry holds the key of its server; both travel with the folder into commits, packages and
copies. Apiiro found keys in 1,122 public copies of that file in November 2026."""
from __future__ import annotations

import json
import re

from ..lazyre import lazy
from ..model import rule
from .base import File, State, line_of, load_jsonc

R_KEPT_KEY = rule(
    "PAH-A027", "A key stands in an agent's settings",
    "The settings of an agent hold a key or a password in plain text: in a command that was allowed for good, in the environment of an MCP server or in a header. The file lies in the project, so the "
    "key goes wherever the folder goes: into a commit, a published package, an archive for a colleague. Stealers and other agents read these files as well.",
    "Replace the key with a new one at the service it belongs to, take it out of the file, and let the setting name an environment variable (${GITHUB_TOKEN}). Allow the command without the key "
    "(`Bash(gh api:*)`). Deleting the line does not take it out of the git history.", attack=("T1552.001",), owasp=("LLM02",),
    refs=("https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again",))

SETTINGS = lazy(r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.?mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.gemini/settings\.json|\.codex/config\.toml|\.vscode/settings\.json|opencode\.jsonc?|\.claude\.json)$", re.I)
_PRIVATE_KEY = lazy(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----")
_GIVEN = lazy(r"\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{20,2000})|\b\w{0,40}(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)\w{0,20}[\"']?\s?[=:]\s?[\"']?([^\s\"'`;|&)<>]{8,2000})|://[^\s/:@\"']{0,80}:([^\s/@\"'$<{]{6,300})@", re.I)
_NAMED_FOR_KEYS = lazy(r"(?:password|passwd|secret|token|api_?key|access_?key|private_?key|authorization)$", re.I)
_NO_KEY = lazy(r"[$<{*%]|x{4,}|\.{3}|your|example|placeholder|change[-_]?me|dummy|sample|redacted|secret|token|passw|insert|replace|0{6,}|1234|abcd|process\.env|localhost", re.I)


def _is_one(value: str) -> bool:
    """A made-up word like `postgres` or `${TOKEN}` is no key; one has letters and digits, or is long and mixed."""
    return len(value) >= 8 and not _NO_KEY.search(value) and bool(re.search(r"\d", value)) and bool(re.search(r"[A-Za-z]", value)) and len(set(value)) >= 7


def key_in(text: str, name: str = "") -> str:
    """What kind of key a text holds, with its first characters; "" when it holds none. name: the setting the text is the value of."""
    from ..checkup import KEY_PATTERNS, KEY_SIGNS

    if _PRIVATE_KEY.search(text):
        return "a private key"
    for kind, pattern in KEY_PATTERNS:
        if any(sign in text for sign in KEY_SIGNS.get(kind, ("",))) and (m := pattern.search(text)) and not re.search(r"(?i)x{6,}|example|your", m.group()):
            return f"a key of {kind} ({m.group()[:7]}…)"
    if name and _NAMED_FOR_KEYS.search(name) and len(text.split()) == 1 and _is_one(text):
        return f"what looks like a key or a password ({len(text)} characters)"
    for m in _GIVEN.finditer(text[:200_000]):
        value = next(g for g in m.groups() if g)
        if _is_one(value):
            return f"what looks like a key or a password ({len(value)} characters)"
    return ""


def _texts(node, path: str = "", name: str = "", depth: int = 0):
    if depth > 12:
        return
    if isinstance(node, str):
        yield path, name, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _texts(v, f"{path}.{k}" if path else str(k), str(k), depth + 1)
    elif isinstance(node, list):
        for v in node:
            yield from _texts(v, path, name, depth + 1)


def kept(text: str) -> list[tuple[str, str, str]]:
    """(place in the settings, kind of key, the text it stands in) for each key in a settings file."""
    data = load_jsonc(text)
    if not isinstance(data, (dict, list)):
        data = {f"line {n}": line for n, line in enumerate(text.split("\n")[:5000], 1) if len(line) < 4000}
    out = []
    for path, name, value in _texts(data):
        if len(value) >= 8 and (kind := key_in(value, name)):
            out.append((path, kind, value))
        if len(out) >= 20:
            break
    return out


def keys_in_settings(state: State, f: File) -> None:
    if not f.text or not SETTINGS.search(f.rel) or state.inert(f.rel):
        return
    for path, kind, value in kept(f.text):
        state.add(R_KEPT_KEY, "medium", f.rel, line_of(f.text, json.dumps(value, ensure_ascii=False)[1:41]), f"{path or 'the file'} holds {kind} in plain text", "", "config")
