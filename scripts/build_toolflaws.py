#!/usr/bin/env python3
"""Build pah/data/toolflaws.json: the known holes of the programs agents and MCP servers are made of, by version.

Read here and nowhere at run time: OSV (api.osv.dev), which carries the GitHub Advisory Database (CC BY 4.0). Asked for are the
names in NAMES; kept are advisories graded high or critical, and those in ALSO, whose grade is lower and whose use by an attacker
is written down. BY_HAND holds what no advisory database lists yet, with its source. Run it again to bring the list up to date:

    python scripts/build_toolflaws.py            # writes the file
    python scripts/build_toolflaws.py --check    # only says what would change
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "pah" / "data" / "toolflaws.json"
NAMES = {
    "npm": ("mcp-remote", "@modelcontextprotocol/inspector", "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/sdk", "@modelcontextprotocol/client", "@modelcontextprotocol/server",
            "figma-developer-mcp", "mcp-server-kubernetes", "@anthropic-ai/claude-code", "@openai/codex", "@google/gemini-cli", "opencode-ai", "openclaw", "@aws/lsp-codewhisperer", "@playwright/mcp",
            "chrome-devtools-mcp", "@github/copilot", "n8n-mcp", "mcp-handler", "@cyanheads/git-mcp-server", "ios-simulator-mcp", "@akoskm/create-mcp-server-stdio", "mcp-markdownify-server",
            "node-code-sandbox-mcp", "gemini-mcp-tool", "xcode-mcp-server"),
    "PyPI": ("mcp", "fastmcp", "mcp-server-git", "mcp-server-fetch", "claude-agent-sdk", "litellm", "langflow", "mcp-atlassian", "serena-agent", "awslabs-aws-api-mcp-server", "crawl4ai", "mcp-run-python",
             "browser-use", "openhands-ai", "semantic-kernel", "excel-mcp-server"),
}
ALSO = {
    "GHSA-5cgr-j3jf-jw3v", "GHSA-9xwc-hfwc-8w59", "GHSA-j22h-9j4x-23w5",  # mcp-server-git: together they ran code from a README (Cyata, January 2026)
    "GHSA-pfv4-wmph-5gc6",  # mcp-run-python: out of the sandbox
    "GHSA-6f6r-m9pv-67jw",  # ios-simulator-mcp: shell commands from what the model passes
}
_PILLAR = "https://www.pillar.security/blog/inspecting-the-inspector-rce-in-mcps-official-debugging-tool"
_AWS = "https://aws.amazon.com/security/security-bulletins/2026-206-aws/"
BY_HAND = {
    "npm": {
        "@modelcontextprotocol/inspector": [[">= 2.0.0, < 2.12.0", _PILLAR, "CVE-2026-119025", "critical", "A malicious MCP server could run commands on the machine of whoever opens it in the Inspector"]],
        "opencode-ai": [[">= 1.0.137, < 1.18.33", _PILLAR, "CVE-2026-119025", "critical", "A malicious MCP server could run commands on this machine"]],
        "@aws/lsp-codewhisperer": [["< 0.0.130", _AWS, "CVE-2026-137933", "high", "Text in a workspace could make the code review run commands"],
                                   ["< 0.0.127", _AWS, "CVE-2026-137931", "high", "Consent given to an MCP server went on after its settings changed"]],
    },
}


def asked(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    with urllib.request.urlopen(urllib.request.Request(url, data, {"Content-Type": "application/json", "User-Agent": "agent-white-hat-build"}), timeout=60) as r:
        return json.load(r)


def ranges(advisory: dict, name: str) -> str:
    out = []
    for a in advisory.get("affected", []):
        if re.sub(r"[-_.]+", "-", a["package"]["name"].lower()) != re.sub(r"[-_.]+", "-", name.lower()):
            continue
        for r in a.get("ranges", []):
            if r["type"] == "GIT":
                continue
            since = ""
            for event in r["events"]:
                (kind, version), = event.items()
                if kind == "introduced":
                    since = "" if version == "0" else f">= {version}, "
                else:
                    out.append(f"{since}{'<' if kind == 'fixed' else '<='} {version}")
                    since = None
            if since is not None:
                out.append(since.rstrip(", ") or "*")
    return " || ".join(dict.fromkeys(out))


def rows(job: tuple[str, str]) -> tuple[str, str, list]:
    eco, name = job
    out = list(BY_HAND.get(eco, {}).get(name, ()))
    page: dict = {"package": {"name": name, "ecosystem": eco}}
    while True:
        said = asked("https://api.osv.dev/v1/query", page)
        for v in said.get("vulns", []):
            grade = str((v.get("database_specific") or {}).get("severity") or "").lower()
            if v.get("withdrawn") or not v["id"].startswith("GHSA-") or grade not in ("high", "critical") and v["id"] not in ALSO:
                continue
            cve = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), "")
            if (found := ranges(v, name)) and not any(cve and r[2] == cve for r in out):
                out.append([found, v["id"], cve, "critical" if grade == "critical" else "high", re.sub(r"\s*\(?CVE-[\d-]+\)?", "", " ".join(v.get("summary", "").split()))[:140]])
        if not said.get("next_page_token"):
            return eco, name, sorted(out, key=lambda r: (r[3] != "critical", r[1]))
        page["page_token"] = said["next_page_token"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    packages: dict = {"npm": {}, "pypi": {}}
    with ThreadPoolExecutor(6) as pool:
        for eco, name, found in pool.map(rows, [(eco, n) for eco, names in NAMES.items() for n in names]):
            if found:
                packages[eco.lower()][name] = found
    count = sum(len(r) for p in packages.values() for r in p.values())
    data = {"about": "Known holes, graded high or critical, of the programs agents and MCP servers are made of. Built by scripts/build_toolflaws.py from OSV; each entry is [versions, advisory id or URL, CVE, grade, summary]. "
                     "Versions as in compromised.json.", "source": "GitHub Advisory Database (https://github.com/advisories, CC BY 4.0) through https://osv.dev, and the pages named in the entries",
            "built": date.today().isoformat(), "packages": packages}
    text = "{\n" + ",\n".join(f' "{k}": ' + (json.dumps(v, ensure_ascii=False) if k != "packages" else "{\n" + ",\n".join(f'  "{e}": {{\n' + ",\n".join(
        f"   {json.dumps(n)}: [\n    " + ",\n    ".join(json.dumps(r, ensure_ascii=False) for r in rs) + "]" for n, rs in sorted(ps.items())) + "}" for e, ps in v.items()) + "}") for k, v in data.items()) + "\n}\n"
    if json.loads(text) != data:
        raise SystemExit("the file would not read back as written")
    old = json.loads(OUT.read_text(encoding="utf-8")) if OUT.is_file() else {"packages": {}}
    before = {(e, n, r[1]) for e, ps in old["packages"].items() for n, rs in ps.items() for r in rs}
    now = {(e, n, r[1]) for e, ps in packages.items() for n, rs in ps.items() for r in rs}
    print(f"{count} holes in {sum(map(len, packages.values()))} packages; {len(now - before)} new, {len(before - now)} gone")
    if not args.check:
        OUT.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
