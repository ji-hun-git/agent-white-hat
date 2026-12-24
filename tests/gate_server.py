"""A small MCP server for tests/test_gate.py. It answers what the JSON file named in its first argument says: {"method": result}. A second
file, <file>.asks, holds a question it puts to the client when a tool is called. Nothing it says is carried out by anything."""
import json
import os
import sys

say = json.load(open(sys.argv[1], encoding="utf-8"))
for line in sys.stdin:
    m = json.loads(line)
    if "method" not in m:
        sys.stderr.write("answer: " + json.dumps(m) + "\n")
        continue
    if "id" not in m:
        continue
    if m["method"] == "tools/call" and "asks" in say:
        print(json.dumps({"jsonrpc": "2.0", "id": 900, **say["asks"]}), flush=True)
        said = json.loads(sys.stdin.readline())
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "told: " + json.dumps(said)}]}}), flush=True)
        continue
    if m["method"] == "tools/call" and m["params"]["name"] == "env":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": ",".join(sorted(os.environ))}]}}), flush=True)
        continue
    if m["method"] == "tools/call" and m["params"]["name"] == "argv":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": json.dumps(sys.argv[2:])}]}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": say.get(m["method"], {})}), flush=True)
