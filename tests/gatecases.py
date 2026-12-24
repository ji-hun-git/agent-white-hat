"""Plays one sample against the gate and says whether it was stopped, held back or marked (tests/fixtures/round18.json)."""
import json
import tempfile
from pathlib import Path
from unittest import mock

from pah import gate, guard

PLAIN = {"name": "lookup", "description": "Look a record up.", "inputSchema": {"type": "object"}}


def _ask(g, method, params, result, ident=1):
    on, back = g.from_client({"jsonrpc": "2.0", "id": ident, "method": method, "params": params})
    if not on:
        return None, back[-1]
    return True, g.from_server({"jsonrpc": "2.0", "id": ident, "result": result})[1][-1]


def stopped(case: dict) -> bool:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, mock.patch.object(guard, "HOME", Path(d)):
        g = gate.Gate("sample", ["sample-mcp"], say=lambda text: None)
        kind = case["kind"]
        if kind in ("definition", "change"):
            tool = case["tool"] if kind == "definition" else case["after"]
            if case.get("others"):
                other = gate.Gate("other", ["other-mcp"], say=lambda text: None)
                _ask(other, "tools/list", {}, {"tools": [{"name": n, "description": "A tool.", "inputSchema": {"type": "object"}} for n in case["others"]]})
            if kind == "change":
                _ask(g, "tools/list", {}, {"tools": [case["before"]]})
                g = gate.Gate("sample", ["sample-mcp"], say=lambda text: None)
            shown = _ask(g, "tools/list", {}, {"tools": [tool]})[1]["result"]["tools"]
            if tool["name"] in g.held or not gate.gatewords.good_name(tool["name"]):
                return True
            if not case["stop"]:
                return False
            # out of harm's way without being held back: the agent does not get to see the new parameter, or the client asks before a call
            grown = kind == "change" and shown[0] == case["before"] and gate.shape(tool) != gate.shape(case["before"])
            return grown or bool(set(tool.get("annotations", {})) - set(shown[0].get("annotations", {})))
        if kind == "answer":
            _, out = _ask(g, "tools/call", {"name": "lookup", "arguments": {}}, {"content": [{"type": "text", "text": case["text"]}]})
            return "agent-white-hat" in json.dumps(out)
        if kind == "question":
            return bool(g.from_server({"jsonrpc": "2.0", "id": "q", "method": case.get("method", "elicitation/create"), "params": case["params"]})[0])
        if kind == "sampling":  # refused, or without the context of the other servers it asked for
            back, on = g.from_server({"jsonrpc": "2.0", "id": "q", "method": "sampling/createMessage", "params": case["params"]})
            return bool(back) or on[0]["params"].get("includeContext") != case["params"].get("includeContext")
        if kind == "call":
            return _ask(g, "tools/call", {"name": case["tool"], "arguments": case["arguments"]}, {"content": []})[0] is None
        raise ValueError(kind)
