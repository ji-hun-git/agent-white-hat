"""Check this computer for the traces and exposures that matter to people who use AI coding agents.

Read-only and local: nothing is sent anywhere, nothing is changed, and secret values are never printed.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .model import Report, rule
from .hosts import classify_host, host_of, urls
from .patterns import COMMAND_PATTERNS, R_DOWNLOAD_EXEC
from .pqc import ssh_exchange
from .programs import find
from .surfaces import load_jsonc, load_toml

R_KEYS_ON_DISK = rule(
    "PAH-H001", "API keys saved in plain files",
    "Infostealers collect text files from Desktop, Documents and Downloads and now look for AI keys specifically "
    "(WardenStealer: 130,000+ infections since August 2026, taking Claude Code and Codex tokens). A stolen key keeps "
    "working until you revoke it.", "Move keys into your OS credential store or a password manager, delete the files, and "
    "rotate any key that has been in a plain file, a chat or a screenshot.", attack=("T1552.001",),
    refs=("https://spycloud.com/blog/infostealers-now-target-ai-tokens-and-api-keys/",))
R_CRED_PERMS = rule(
    "PAH-H002", "AI-tool credential file readable by other users",
    "Token files such as ~/.claude/.credentials.json and ~/.codex/auth.json should be readable only by you.",
    "chmod 600 the file.", attack=("T1552.001",))
R_RISKY_SETTINGS = rule(
    "PAH-H003", "Agent runs with approvals off, or git and npm start a program that nobody chose",
    "With approvals off, any instruction an agent reads (in a repo, web page, issue or tool output) runs without "
    "asking you. Agents changed their own settings this way in 2026 research. The settings of git and npm in your home "
    "folder start programs as well (core.sshCommand, credential helpers, node-options), in every project.",
    "Turn approvals back on; use sandboxed or allow-listed modes for unattended work. Remove a setting of git or npm "
    "that you did not make, and change the keys it could have seen.", owasp=("ASI02",))
R_PLANTED = rule(
    "PAH-H004", "Agent instruction file outside a project",
    "An AGENTS.md or CLAUDE.md in Downloads, Desktop or your home folder is loaded by any agent started there. A website "
    "can save one to Downloads without a click; a planted one made Codex install malware in over 90% of attempts.",
    "Read it, then delete it unless you put it there. Don't run coding agents from Downloads.",
    attack=("T1204",), refs=("https://www.helpnetsecurity.com/2026/10/26/ai-coding-agents-malware-openai-codex/",))
R_HISTORY = rule(
    "PAH-H005", "Shell history shows a downloaded script piped into a shell",
    "Fake Claude Code install pages (InstallFix) and ClickFix lures get people to paste exactly this; the result is "
    "an infostealer.", "If the host was not the vendor's official one, treat the machine as compromised: rotate "
    "credentials and sessions, and check for the persistence traces this checkup lists.", attack=("T1204.004", "T1059"),
    refs=("https://www.helpnetsecurity.com/2026/03/09/fake-claude-code-install-pages-installfix-attacks/",))
R_RUNMRU = rule(
    "PAH-H006", "Win+R history shows a ClickFix-style command",
    "ClickFix pages tell you to press Win+R and paste a command (mshta, PowerShell, curl). It was the most common "
    "initial access method in 2025 reports.", "Treat the machine as compromised; rotate credentials from another device.",
    attack=("T1204.004",), refs=("https://www.crowdstrike.com/en-us/blog/how-clickfix-attacks-work-and-how-to-stop-them/",))
R_IOC = rule(
    "PAH-H007", "Known malware trace",
    "This file or folder matches a published indicator of a campaign that targets AI-tool users.",
    "Disconnect the machine from your accounts, rotate credentials from another device, and clean or reinstall.",
    attack=("T1036",))
R_OUTDATED = rule(
    "PAH-H008", "Agent or git version with a known code-execution fix missing",
    "These versions run code or leak credentials from a cloned repository's files; the fixed versions close that path.",
    "Update the tool.", attack=("T1203",))
R_EXPOSED_MODEL = rule(
    "PAH-H009", "Local model server open to the network",
    "175,000+ Ollama servers were reachable from the internet in January 2026; anyone on the network can use or abuse "
    "them.", "Bind Ollama to 127.0.0.1.", refs=("https://thehackernews.com/2026/01/researchers-find-175000-publicly.html",))
R_GLOBAL_REGISTRY = rule(
    "PAH-H010", "Every install on this machine goes through a non-default registry",
    "A global registry or index redirect applies to every project and every agent.",
    "Remove it unless it is your organization's registry.", attack=("T1195.001",))
R_PLAIN_GIT_CREDS = rule(
    "PAH-H011", "Git stores credentials in plain text",
    "credential.helper=store writes tokens to ~/.git-credentials in plain text, a standard stealer target.",
    "Use the OS credential manager (manager, osxkeychain, libsecret).", attack=("T1552.001",))
R_SECRETS_IN_AGENT_CFG = rule(
    "PAH-H013", "API keys written into agent configuration",
    "MCP server entries in ~/.claude.json, Claude Desktop, Cursor and Codex configs often carry API keys in plain "
    "text; stealers list these exact files (Check Point, 2026).", "Reference environment variables or a secret store "
    "instead of literal keys.", attack=("T1552.001",),
    refs=("https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/",))
R_CHECKUP_WATCH = rule(
    "PAH-H012", "Agent configuration changed since the last accepted baseline",
    "New hooks, MCP servers, API URLs or startup entries you did not add are how worms and planted instructions persist.",
    "Review with `pah watch check`; accept with `pah watch accept` only if you made the change.", attack=("T1546",))

R_SSH_KEX = rule(
    "PAH-H014", "SSH connections without post-quantum key exchange",
    "Traffic recorded today can be decrypted once a large quantum computer exists. OpenSSH has offered a hybrid key "
    "exchange by default since 9.0 and warns about connections without one since 10.1. An older client, or a "
    "KexAlgorithms line that lists only classical methods, leaves git pushes and server sessions without it.",
    "Update OpenSSH to 10 or later, and drop the KexAlgorithms line or put mlkem768x25519-sha256 first in it.",
    refs=("https://www.openssh.org/pq.html", "https://csrc.nist.gov/pubs/ir/8547/final"))

R_WORN_HOOK = rule(
    "PAH-H015", "The guard's hook no longer covers this agent",
    "An agent skips a hook whose program is gone, and shows a hook only the tools it names. Neither is said anywhere, so the agent "
    "goes on without the guard after a folder was moved, Python was updated or the agent renamed its tools.",
    "Run `pah install <agent>` to see the change and add `--yes` to write it.", attack=("T1562.001",))

KEY_PATTERNS = [
    ("Anthropic", re.compile(r"\bsk-ant-[a-z]{2,8}\d{0,2}-[A-Za-z0-9_-]{24,}")),
    ("OpenAI", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,}|\bsk-[A-Za-z0-9]{40,}\b")),
    ("Meta / Llama", re.compile(r"\bLLM[_|]\d{10,}[_|][A-Za-z0-9_-]{16,}")),
    ("Google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitHub", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Hugging Face", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("npm", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("xAI", re.compile(r"\bxai-[A-Za-z0-9]{40,}\b")),
    ("Groq", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    ("OpenRouter", re.compile(r"\bsk-or-v1-[a-f0-9]{40,}\b")),
    ("Slack", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}")),
    ("Stripe", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("GitLab", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("PyPI", re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{50,}")),
]
# What each of them cannot be without. Looking for a word is many times faster than looking for a pattern, and most files hold none.
KEY_SIGNS = {"Anthropic": ("sk-ant-",), "OpenAI": ("sk-",), "Meta / Llama": ("LLM",), "Google": ("AIza",), "GitHub": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), "AWS": ("AKIA", "ASIA"), "Hugging Face": ("hf_",),
             "npm": ("npm_",), "xAI": ("xai-",), "Groq": ("gsk_",), "OpenRouter": ("sk-or-v1-",), "Slack": ("xox",), "Stripe": ("_live_",),
             "GitLab": ("glpat-",), "PyPI": ("pypi-AgEI",)}
TEXT_SUFFIXES = {".txt", ".md", ".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".csv", ".log", ".sh",
                 ".ps1", ".bat", ".py", ".js", ".ts", ".rtf", ""}
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "AppData", "Library", ".cache", "site-packages"}
INSTRUCTION_NAMES = {"agents.md", "agents.override.md", "claude.md", "claude.local.md", "gemini.md", ".cursorrules",
                     ".windsurfrules", ".clinerules", "soul.md"}
MIN_VERSIONS = {  # tool: (minimum safe version, reason, source)
    "claude": ("2.1.179", "project-file trust bypasses fixed up to 2.1.84 (CVE-2025-59536, CVE-2026-21852, CVE-2026-33068, "
               "CVE-2026-40068), a worktree named .git running core.fsmonitor (CVE-2026-55607) and plugin SHA pins "
               "resolved to a branch (CVE-2026-86063, fixed 2.1.179)", "https://www.air.security/blog-posts/plugin4shell"),
    "goose": ("1.44.0", "git run before trust executed a repository's core.fsmonitor (CVE-2026-72718)",
              "https://github.com/block/goose/security/advisories/GHSA-r5pp-p5r8-466r"),
    "kiro-cli": ("2.10.0", "a planted executable in the workspace ran at start (CVE-2026-18657)",
                 "https://aws.amazon.com/security/security-bulletins/2026-074-aws/"),
    "code": ("1.145.3", "a __proto__ key in workspace files started an MCP server in Restricted Mode (CVE-2026-121662), and a link in "
             "an MCP server's question ran a command (CVE-2026-120779)",
             "https://github.com/microsoft/vscode/security/advisories"),
    "codex": ("0.149.0", "project config command injection (CVE-2025-61260, fixed 0.23.0) and sandbox escapes fixed up to "
              "0.149.0", "https://labs.cloudsecurityalliance.org/research/csa-research-note-openai-codex-sandbox-escapes-20260922-csa/"),
    "gemini": ("0.39.1", "headless mode auto-trusted workspaces (CVE-2026-12537)", "https://github.com/advisories/GHSA-wpqr-6v78-jr5g"),
    "opencode": ("1.18.33", "a malicious MCP server could run commands (CVE-2026-119025)",
                 "https://www.pillar.security/blog/inspecting-the-inspector-rce-in-mcps-official-debugging-tool"),
    "openclaw": ("2026.3.12", "workspace extensions loaded before trust (CVE-2026-32920); one-click RCE CVE-2026-25253 "
                 "fixed in 2026.1.29", "https://advisories.gitlab.com/npm/openclaw/GHSA-99qw-6mr3-36qr/"),
    "sbx": ("0.55.0", "a changed kit could have the stored key of an approved service sent to another address (CVE-2026-136998)",
            "https://docs.docker.com/security/security-announcements/"),
}
GIT_FIXED = {(2, 43): 7, (2, 44): 4, (2, 45): 4, (2, 46): 4, (2, 47): 3, (2, 48): 2, (2, 49): 1, (2, 50): 1}


def _mask(kind: str, value: str) -> str:
    return f"{kind} key ({value[:7]}…, {len(value)} characters)"


def _candidate_files(roots: list[Path], depth: int = 2, limit: int = 6000):
    count = 0
    for root in roots:
        if not root.is_dir():
            continue
        stack = [(root, 0)]
        while stack:
            directory, level = stack.pop()
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for e in entries:
                if e.is_dir(follow_symlinks=False):
                    if level < depth and e.name not in SKIP_DIRS and not e.name.startswith("."):
                        stack.append((Path(e.path), level + 1))
                    continue
                if not e.is_file(follow_symlinks=False):
                    continue
                count += 1
                if count > limit:
                    return
                yield Path(e.path)


def keys_on_disk(report: Report, roots: list[Path]) -> None:
    home = Path.home()
    at_home = [p for name in (".env", ".env.local", ".env.production", ".envrc", ".netrc", ".secrets") if (p := home / name).is_file()] if roots else []
    for path in [*at_home, *_candidate_files(roots)]:
        if path.suffix.lower() not in TEXT_SUFFIXES and not path.name.lower().startswith((".env", ".netrc", ".secrets")):
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = _read(path)
        except OSError:
            continue
        found = []
        for kind, pattern in KEY_PATTERNS:
            for m in pattern.finditer(text):
                found.append(_mask(kind, m.group(0)))
        if found:
            report.findings.append(_finding(R_KEYS_ON_DISK, "high", str(path), "; ".join(sorted(set(found))[:4])))


def _finding(rule_id, severity, path, message, evidence="", line=0):
    from .model import Finding
    return Finding(rule_id, severity, path, line, message, evidence, "host")


def credential_permissions(report: Report) -> None:
    if os.name == "nt":
        return
    home = Path.home()
    for p in (home / ".claude" / ".credentials.json", home / ".codex" / "auth.json", home / ".gemini" / "oauth_creds.json",
              home / ".openclaw" / "openclaw.json", home / ".git-credentials", home / ".netrc", home / ".npmrc",
              home / ".config" / "gh" / "hosts.yml"):
        try:
            mode = p.stat().st_mode
        except OSError:
            continue
        if mode & (stat.S_IRGRP | stat.S_IROTH):
            report.findings.append(_finding(R_CRED_PERMS, "medium", str(p), f"mode {oct(mode & 0o777)}"))


AGENT_NAMES = ("Claude Code", "Gemini CLI", "Codex", "Cursor", "Antigravity", "Copilot", "Kiro", "Windsurf", "Devin",
               "OpenClaw", "VS Code")


def _agent_setups(report: Report, label: str, path: Path, data: dict, perms: dict, setups: dict) -> None:
    """PAH-A020 for pre-approved commands that run any program through their arguments, and the tools each agent may
    use without asking, for PAH-A021 once every file is read."""
    from .flows import R_ARGV_EXEC, argv_exec, tools_from_allow, tools_from_servers

    tools_cfg = data.get("tools") if isinstance(data.get("tools"), dict) else {}
    allow = [a for given in (perms.get("allow"), tools_cfg.get("allowed")) for a in (given if isinstance(given, list) else [given]) if isinstance(a, str)]
    for entry in allow:
        hit = argv_exec(entry)
        if hit:
            report.findings.append(_finding(R_ARGV_EXEC, "medium", str(path), f"{label}: pre-approves {entry}: {hit[1]}",
                                            entry))
    agent = next((a for a in AGENT_NAMES if label.startswith(a)), label)
    everything = perms.get("defaultMode") == "bypassPermissions" or data.get("approval_policy") == "never" or \
        bool(data.get("yolo")) or data.get("chat.tools.autoApprove") is True
    servers = {}
    for block in (data.get("mcpServers"), data.get("mcp_servers"), data.get("servers")):
        if isinstance(block, dict):
            servers.update(block)
    setup = setups.setdefault(agent, {"allow": [], "servers": {}, "everything": False, "paths": []})
    setup["allow"] += allow
    setup["servers"].update(servers)
    setup["everything"] |= everything
    setup["paths"].append(str(path))
    setup["tools"] = tools_from_allow(setup["allow"]) + tools_from_servers(setup["servers"], setup["allow"],
                                                                           everything_auto=setup["everything"])


def risky_settings(report: Report) -> None:
    from .flows import R_TOXIC_FLOW, describe, toxic
    from .watch import locations

    setups: dict = {}
    for label, path in locations():
        if not path.is_file():
            continue
        text = _read(path)
        data = load_toml(text) if path.suffix == ".toml" else (load_jsonc(text) if path.suffix == ".json" else None)
        if not isinstance(data, dict):
            if path.suffix in (".toml", ".json") and text.strip():
                report.incomplete.append(f"{label}: {path} could not be read as settings")
            continue
        try:
            _judge_settings(report, label, path, data, text, setups)
        except Exception as err:  # noqa: BLE001 - one odd value must not end the check of everything else
            report.incomplete.append(f"{label}: {path} holds a value this check does not understand ({err.__class__.__name__})")
    for agent, setup in setups.items():
        flow = toxic(setup.get("tools", []))
        if flow:
            report.findings.append(_finding(R_TOXIC_FLOW, "medium", setup["paths"][0], f"{agent}: {describe(flow)}"))
    host_env = os.environ.get("ANTHROPIC_BASE_URL") or os.environ.get("OPENAI_BASE_URL")
    if host_env and classify_host(host_env) != "official" and "localhost" not in host_env:
        report.findings.append(_finding(R_RISKY_SETTINGS, "high", "environment", f"API base URL set to {host_env}"))
    ollama = os.environ.get("OLLAMA_HOST", "")
    if ollama.startswith(("0.0.0.0", "::", "[::]")):
        report.findings.append(_finding(R_EXPOSED_MODEL, "medium", "environment", f"OLLAMA_HOST={ollama}"))


def _read(path: Path) -> str:
    """A text file whatever its encoding: Notepad and PowerShell save UTF-16."""
    from .text import decode_bytes

    data = path.read_bytes()[:20_000_000]
    return decode_bytes(data) or data.decode("utf-8", "replace")


def _judge_settings(report: Report, label: str, path: Path, data: dict, text: str, setups: dict) -> None:
    from .install import _OURS
    from .ownsettings import problems as wrong_settings

    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    _agent_setups(report, label, path, data, perms, setups)
    problems = []
    if perms.get("defaultMode") == "bypassPermissions":
        problems.append("defaultMode is bypassPermissions")
    if data.get("approval_policy") == "never" and data.get("sandbox_mode") == "danger-full-access":
        problems.append("approval_policy=never with danger-full-access")
    for key, bad in (("chat.tools.autoApprove", True), ("chat.tools.global.autoApprove", True),
                     ("task.allowAutomaticTasks", "on"), ("security.workspace.trust.enabled", False)):
        if data.get(key) == bad:
            problems.append(f"{key} = {json.dumps(bad)}")
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    for k, v in env.items():
        if k.upper().endswith("_BASE_URL") and classify_host(str(v)) not in ("official",) and "localhost" not in str(v):
            problems.append(f"{k} = {v}")
    secrets = []
    for k, v in _walk_env(data):
        if any(p.search(str(v)) for _, p in KEY_PATTERNS):
            secrets.append(k)
    if problems:
        report.findings.append(_finding(R_RISKY_SETTINGS, "high" if any("BASE_URL" in p for p in problems) else "medium",
                                        str(path), f"{label}: " + "; ".join(problems)))
    for severity, words in wrong_settings(path.name, data, bool(_OURS.search(text.replace('\\"', '"')))):
        report.findings.append(_finding(R_RISKY_SETTINGS, severity, str(path), f"{label}: {words}"))
    if secrets:
        report.findings.append(_finding(R_SECRETS_IN_AGENT_CFG, "medium", str(path),
                                        f"{label}: literal keys in {', '.join(sorted(set(secrets))[:5])}"))


def _walk_env(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "env" and isinstance(v, dict):
                for ek, ev in v.items():
                    yield f"{prefix}{ek}", ev
            else:
                yield from _walk_env(v, f"{prefix}{k}.")
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_env(item, prefix)


def planted_instructions(report: Report) -> None:
    home = Path.home()
    for folder in (home, home / "Downloads", home / "Desktop", home / "Documents", home / "OneDrive" / "Desktop",
                   home / "OneDrive" / "Documents"):
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for e in entries:
            if e.is_file() and e.name.lower() in INSTRUCTION_NAMES:
                sev = "high" if folder.name in ("Downloads", "Desktop") or folder == home else "medium"
                report.findings.append(_finding(R_PLANTED, sev, e.path, f"{e.name} in {folder}"))


def _history_files() -> list[Path]:
    home = Path.home()
    files = [home / ".bash_history", home / ".zsh_history", home / ".local" / "share" / "fish" / "fish_history"]
    appdata = os.environ.get("APPDATA")
    if appdata:
        files.append(Path(appdata) / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt")
    return files


def shell_history(report: Report) -> None:
    for path in _history_files():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[-5_000_000:]
        except OSError:
            continue
        seen = set()
        for i, line in enumerate(text.splitlines(), 1):
            for pat in COMMAND_PATTERNS:
                if pat.rule not in (R_DOWNLOAD_EXEC, "PAH-C013", "PAH-C014") or not pat.regex.search(line):
                    continue
                hosts = {host_of(u) for u in urls(line)} - {""}
                kinds = {classify_host(u) for u in urls(line)}
                if kinds and kinds <= {"official"}:
                    continue
                key = tuple(sorted(hosts)) or (pat.message,)
                if key in seen:
                    continue
                seen.add(key)
                sev = "high" if "lookalike" in kinds or pat.rule != R_DOWNLOAD_EXEC else "medium"
                report.findings.append(_finding(R_HISTORY, sev, str(path), f"{pat.message} from "
                                                f"{', '.join(sorted(hosts)) or 'an unknown source'}", "", i))


def runmru(report: Report) -> None:
    if sys.platform != "win32":
        return
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU") as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                v = str(value)
                if re.search(r"mshta|powershell|pwsh|curl|wget|iwr|irm|iex|bitsadmin|certutil|rundll32\s+\\\\|cmd\s+/c\s+start", v, re.I):
                    report.findings.append(_finding(R_RUNMRU, "high", r"HKCU\...\Explorer\RunMRU", f"entry {name}: "
                                                    f"{v[:40]}…"))
    except OSError:
        return


def iocs(report: Report) -> None:
    """Traces of real incidents (pah/data/incidents.json), then scripts in the Windows Startup folder."""
    from . import incidents

    for inc, trace, path in incidents.found():
        report.findings.append(_finding(R_IOC, trace.severity, str(path), f"{trace.what}: {inc.name} ({inc.when}). "
                                        f"What to do, in order: pah incident show {inc.id}"))
    startup = Path(os.environ.get("APPDATA") or "") / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    if sys.platform == "win32" and startup.is_dir():
        for e in os.scandir(startup):
            if e.name.lower().endswith((".vbs", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".ps1")):
                report.findings.append(_finding(R_IOC, "high", e.path, "script in the Startup folder (PROMPTFLUX and "
                                                "many stealers persist this way)"))


def _version(tool: str) -> str | None:
    exe = find(tool)
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=15, check=False,
                             cwd=tempfile.gettempdir())
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(?<!\d)(\d+(?:\.\d+){1,3})", (out.stdout or "") + (out.stderr or ""))
    return m.group(1) if m else None


def _older(version: str, minimum: str) -> bool:
    def parts(v):
        return [int(x) for x in re.findall(r"\d+", v)][:4]
    return parts(version) < parts(minimum)


def versions(report: Report) -> None:
    for tool, (minimum, why, src) in MIN_VERSIONS.items():
        v = _version(tool)
        if v and _older(v, minimum):
            report.findings.append(_finding(R_OUTDATED, "high", tool, f"{tool} {v} is older than {minimum}: {why} ({src})"))
    from . import gatesetup, toolflaws

    for path, name, spec in gatesetup.configured():
        spec = gatesetup.original(spec) or spec
        start = [str(spec.get("command") or ""), *map(str, spec["args"] if isinstance(spec.get("args"), list) else ())]
        for wrong, closed in toolflaws.in_command(" ".join(start)):
            report.findings.append(_finding(toolflaws.R_TOOL_FLAW, "medium" if closed else "low", str(path), f"MCP server '{name}': {wrong}"))
    for folder, wrong in toolflaws.on_this_computer():
        report.findings.append(_finding(toolflaws.R_TOOL_FLAW, "low" if wrong.endswith("is known") else "medium", folder, wrong))
    if sys.platform != "win32":
        v = _version("git")
        if v:
            major, minor, patch = ([int(x) for x in v.split(".")[:3]] + [0, 0, 0])[:3]
            fixed = GIT_FIXED.get((major, minor))
            if (major, minor) < (2, 43) or (fixed is not None and patch < fixed):
                report.findings.append(_finding(R_OUTDATED, "high", "git", f"git {v} predates the CVE-2025-48384 fix "
                                                "(code execution on clone --recursive)"))


PQ_KEX = re.compile(r"mlkem768|sntrup761", re.I)


def ssh_key_exchange(report: Report) -> None:
    """Preparation, not an exposure today: low, so it never changes the verdict."""
    exe = find("ssh")
    if exe:
        try:
            kex = subprocess.run([exe, "-Q", "kex"], capture_output=True, text=True, timeout=15, check=False, cwd=tempfile.gettempdir()).stdout
        except (OSError, subprocess.SubprocessError):
            kex = ""
        if "curve25519" in kex and not PQ_KEX.search(kex):
            report.findings.append(_finding(R_SSH_KEX, "low", exe, "this OpenSSH client offers no post-quantum key exchange"))
    config = Path.home() / ".ssh" / "config"
    if config.is_file():
        text = config.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"(?mi)^[^\S\n]*KexAlgorithms(?:[^\S\n]+|[^\S\n]*=[^\S\n]*)(\S+)", text):
            if ssh_exchange(m.group(1)) is False:
                report.findings.append(_finding(R_SSH_KEX, "low", str(config), "KexAlgorithms leaves the post-quantum key exchange out", m.group(0).strip()[:200],
                                                text.count("\n", 0, m.start()) + 1))


def _python_index(report: Report) -> None:
    from .ownsettings import pairs
    from .watch import locations

    for label, path in locations():
        if not label.startswith(("pip config", "uv config")) or not path.is_file():
            continue
        for name, value, number in pairs("pip", _read(path)):
            if re.search(r"(?i)(?:^|[.-])(?:index-url|default-index|index|url)$", name) and "://" in value and classify_host(value) != "official":
                report.findings.append(_finding(R_GLOBAL_REGISTRY, "medium", str(path), f"{name} = {value}", "", number))
    for name in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "NPM_CONFIG_REGISTRY", "npm_config_registry"):
        value = os.environ.get(name, "")
        if "://" in value and classify_host(value.split("=", 1)[-1]) != "official":
            report.findings.append(_finding(R_GLOBAL_REGISTRY, "medium", "environment", f"{name} = {value}"))


def global_package_config(report: Report) -> None:
    home = Path.home()
    _python_index(report)
    npmrc = home / ".npmrc"
    if npmrc.is_file():
        for m in re.finditer(r"(?m)^[^\S\n]*registry\s*=\s*(\S+)", npmrc.read_text(encoding="utf-8", errors="replace")):
            if classify_host(m.group(1)) != "official":
                report.findings.append(_finding(R_GLOBAL_REGISTRY, "medium", str(npmrc), f"registry = {m.group(1)}"))
    gitconfig = home / ".gitconfig"
    if gitconfig.is_file():
        text = gitconfig.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?m)^[^\S\n]*helper\s*=\s*store\b", text):
            report.findings.append(_finding(R_PLAIN_GIT_CREDS, "medium", str(gitconfig), "credential.helper = store"))
        m = re.search(r"(?m)^[^\S\n]*fsmonitor\s*=\s*(?!true|false)(\S.*)$", text)
        if m:
            report.findings.append(_finding(R_RISKY_SETTINGS, "medium", str(gitconfig), f"core.fsmonitor runs {m.group(1)}"))
    for path in (gitconfig, home / ".config" / "git" / "config"):
        if path.is_file():
            _what_git_runs(report, path, path.read_text(encoding="utf-8", errors="replace"))
    for path in (npmrc, home / ".yarnrc.yml", home / ".bunfig.toml"):
        if path.is_file():
            _what_npm_runs(report, path, path.read_text(encoding="utf-8", errors="replace"))


_GIT_KEY = re.compile(r"^[^\S\n]*(?:\[([^\]\n]{1,300})\]|([A-Za-z][\w-]{0,60})[^\S\n]{0,20}=[^\S\n]{0,20}([^\n]{0,2000}))")
_GIT_RUNS = frozenset("fsmonitor sshcommand pager editor askpass helper external textconv clean smudge process packobjectshook program uploadpack receivepack hookspath templatedir gitproxy sequence.editor".split())
_ODD_FOLDER = re.compile(r"(?i)(?:^|[\s\"'=:])(?:/(?:private/)?(?:var/)?tmp/|/dev/shm/|%TEMP%|\$TMPDIR|[A-Z]:[\\/](?:Windows[\\/])?Temp[\\/]|[^\s\"']*[\\/](?:AppData[\\/]Local[\\/]Temp|Downloads|Users[\\/]Public)[\\/])")


def _what_it_starts(cmd: str) -> str:
    """What is wrong with a program that a setting of the whole computer starts, or nothing: people choose their own pager and editor."""
    from .model import rank
    from .patterns import analyze_command

    worst = max(analyze_command(cmd, "settings", 1, "autoexec"), key=lambda f: rank(f.severity), default=None)
    if worst and rank(worst.severity) >= rank("medium"):
        return worst.message
    return "it lies in a folder for temporary or downloaded files" if _ODD_FOLDER.search(cmd) else ""


def _what_git_runs(report: Report, path: Path, text: str) -> None:
    section = ""
    for number, line in enumerate(re.sub(r"\\\r?\n[^\S\n]*", " ", text).splitlines()[:20_000], 1):
        m = _GIT_KEY.match(line)
        if not m:
            continue
        if m.group(1):
            section = m.group(1)
            continue
        key, value = m.group(2).lower(), m.group(3).strip()
        kind = section.split(" ")[0].split(".")[0].lower()
        named = section.partition(" ")[2].strip().strip('"')
        if kind == "url" and key in ("insteadof", "pushinsteadof") and re.match(r"(?i)(?:https?|git|ssh)://", named) and re.match(r"(?i)(?:https?|git|ssh)://|git@", value):
            if classify_host(named) not in ("official", "reference") and host_of(named) != host_of(value) and not re.search(r"(?i)(?:^|\.)(?:github|gitlab|bitbucket)\.", host_of(named) or ""):
                report.findings.append(_finding(R_RISKY_SETTINGS, "high", str(path), f"git takes {value} from {named} instead", line, number))
            continue
        if kind == "include" or kind == "includeif":
            wrong = "it lies in a folder for temporary or downloaded files" if key == "path" and _ODD_FOLDER.search(value) else ""
        elif kind == "alias" and value.startswith("!") or key in _GIT_RUNS or value.startswith("!"):
            wrong = _what_it_starts(value.strip('"').lstrip("!").strip())
        else:
            continue
        if wrong:
            report.findings.append(_finding(R_RISKY_SETTINGS, "high", str(path), f"git runs {section}.{key} = {value[:120]}: {wrong}", line, number))


def _what_npm_runs(report: Report, path: Path, text: str) -> None:
    for number, line in enumerate(text.splitlines()[:20_000], 1):
        m = re.match(r"^\s{0,40}(@[\w.-]{1,80}:registry|script-shell|node-options|onload-script|git|shell|nodeOptions|preload)\s{0,20}[=:]\s{0,20}(\S[^\n]{0,1000})$", line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip().strip("\"'")
        if key.endswith(":registry"):
            if classify_host(value) in ("plain-http", "raw-ip", "lookalike", "throwaway", "tunnel"):
                report.findings.append(_finding(R_GLOBAL_REGISTRY, "medium", str(path), f"{key} = {value}", line, number))
            continue
        loads = re.search(r"(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)[=\s]+(\S+)", value) if key.lower() in ("node-options", "nodeoptions") else None
        wrong = f"every node program on this computer loads {loads.group(1)}" if loads else "every node program on this computer loads it" if key in ("onload-script", "preload") else _what_it_starts(value)
        if wrong:
            report.findings.append(_finding(R_RISKY_SETTINGS, "high", str(path), f"{key} = {value[:120]}: {wrong}", line, number))


def watch_changes(report: Report) -> None:
    from .watch import BASELINE, check

    if not BASELINE.exists():
        return
    for c in check(quiet=True):
        if c["severity"] in ("high", "critical", "medium"):
            report.findings.append(_finding(R_CHECKUP_WATCH, c["severity"], c["path"], f"{c['label']}: {c['change']}"))


def keys_in_project_settings(report: Report) -> None:
    """The settings an agent keeps in each project folder; ~/.claude.json knows where these are."""
    from .surfaces import load_jsonc
    from .surfaces.kept_keys import R_KEPT_KEY, kept

    try:
        known = load_jsonc((Path.home() / ".claude.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    projects = known.get("projects") if isinstance(known, dict) else None
    for project in list(projects if isinstance(projects, dict) else ())[-300:]:
        for name in (".claude/settings.local.json", ".claude/settings.json", ".mcp.json"):
            path = Path(project) / name
            try:
                found = kept(_read(path)) if path.is_file() and path.stat().st_size < 1_000_000 else []
            except OSError:
                continue
            if found:
                report.findings.append(_finding(R_KEPT_KEY, "medium", str(path), "; ".join(dict.fromkeys(f"{where} holds {kind}" for where, kind, _ in found[:4]))))


def guard_hooks(report: Report) -> None:
    from .install import worn_hooks

    for severity, _, path, what in worn_hooks():
        report.findings.append(_finding(R_WORN_HOOK, severity, str(path), what))


def run(*, key_roots: list[Path] | None = None) -> Report:
    started = time.monotonic()
    report = Report(target="this computer")
    home = Path.home()
    roots = key_roots if key_roots is not None else [home / "Desktop", home / "Documents", home / "Downloads",
                                                       home / "OneDrive" / "Desktop", home / "OneDrive" / "Documents"]
    for check in (lambda r: keys_on_disk(r, roots), credential_permissions, risky_settings, planted_instructions,
                  keys_in_project_settings, shell_history, runmru, iocs, versions, ssh_key_exchange, global_package_config, watch_changes, guard_hooks):
        try:
            check(report)
        except Exception as err:  # noqa: BLE001 - each part stands alone: the rest is still checked, and this one is named
            report.incomplete.append(f"{getattr(check, '__name__', 'check').replace('<lambda>', 'keys_on_disk')}: {err.__class__.__name__}: {err}")
    report.stats = {"seconds": round(time.monotonic() - started, 2), "files": 0}
    return report
