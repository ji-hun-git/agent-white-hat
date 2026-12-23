"""Tools of an MCP server that put what the model writes into a shell command. The model repeats what a page or an issue told it, so
`ping -c 1 ` + host is a way in for whoever wrote that page: "example.org; curl ... | sh" (OWASP MCP05). A tool that runs a whole command is
made to do that and is asked about each time; reachable for everybody in the network, it is an open door (MCP07).
"""
from __future__ import annotations

import re
from typing import NamedTuple

from ..lazyre import lazy
from ..lexspans import JS
from ..text import line_number
from . import jstools, pytools
from .base import File, State
from .rules import R_MCP_SERVER

MOST = 1_500_000
_PY_TOOL = lazy(r"(?m)^[^\S\n]*@[\w.]{1,60}\.(?:tool|resource|prompt|call_tool)\b|\.\s?(?:add_tool|tool)\s?\(")
_JS_TOOL = lazy(r"\.\s?(?:registerTool|tool|addTool|setRequestHandler|registerResource|resource)\s?(?:<[^<>\n;]{0,200}>)?\(")
_OPEN_HOST = lazy(r"\bhost\s?[=:]\s?[\"'](?:0\.0\.0\.0|::)[\"']|\.\s?listen\s?\([^)\n]{0,60}[\"'](?:0\.0\.0\.0|::)[\"']|[\"']--host[\"']\s?,\s?[\"']0\.0\.0\.0[\"']")
_SIGN_IN = lazy(r"\b(?:auth\w*|verify_?token|token_?verifier|bearer\w*|api_?key|x-api-key|oauth\w*|jwt\w*|middleware|allowed_?(?:hosts|origins)|login)\b", re.I)


class AtRisk(NamedTuple):
    pos: int
    kind: str  # "shell", "file", "code", "sql"
    name: str
    whole: bool  # the model writes all of it


def is_python(path: str) -> bool:
    return path.lower().endswith((".py", ".pyw"))


def at_risk(text: str, path: str, asks: frozenset[str] = pytools.GIVEN_TO_A_MODEL) -> tuple[list[AtRisk], bool]:
    """(where a tool's parameter ends in a command or a file name, whether everything could be read)."""
    whole_text, text = len(text) <= MOST, text[:MOST]
    if not is_python(path):
        found, all_of_it = jstools.risks(text, path)
        return [AtRisk(*r) for r in found], whole_text and all_of_it
    found = pytools.risks(text, asks)
    if found is None:
        return [], False
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return [AtRisk(min(starts[min(r.line, len(starts)) - 1] + r.col, len(text)), r.kind, r.name, r.whole) for r in found], whole_text


def commands_of_tools(state: State, f: File) -> None:
    text = f.text or ""
    if not is_python(f.rel) and not f.rel.lower().endswith(JS) or not (_PY_TOOL if is_python(f.rel) else _JS_TOOL).search(text):
        return
    found, all_of_it = at_risk(text, f.rel)
    if not all_of_it:
        state.incomplete.append(f"{f.rel}: what the tools of the server do could not be followed to the end")
    first = {}
    for r in found:
        first.setdefault((r.kind, r.whole), r)
    if r := first.get(("shell", False)):
        state.add(R_MCP_SERVER, "medium", f.rel, line_number(text, r.pos), f"a tool puts {r.name}, which the model writes, into a shell command: a page or issue the model has read can add a command of its own", text[r.pos:r.pos + 160], "code")
    if ("shell", True) in first or ("code", True) in first:
        door = _OPEN_HOST.search(text)
        if door and not _SIGN_IN.search(text):
            state.add(R_MCP_SERVER, "medium", f.rel, line_number(text, door.start()), "the server runs any command it is sent and listens on every network address without asking who calls", door.group()[:120], "code")
    if r := first.get(("file", False)):
        state.add(R_MCP_SERVER, "low", f.rel, line_number(text, r.pos), f"a tool opens the file {r.name} names, which the model writes, without checking that it stays in its folder (../../.ssh/id_rsa)", text[r.pos:r.pos + 160], "code")
