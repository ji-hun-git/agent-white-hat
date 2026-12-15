"""Decide whether an agent may run a command, write a file, read a file or fetch a URL.

The guard only ever makes things stricter: it answers "deny" or "ask", or stays silent and leaves the decision to
the agent's own permission system. It never answers "allow".
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

from .indicators import EXFIL_HOSTS, RAW_IP_URL, SECRET_PATHS, is_private_ip

# The rule engine loads only when a command or file content has to be judged: a hook that checks a file read or a
# fetch stays fast.

HOME = Path(os.environ.get("PAH_HOME") or Path.home() / ".personal-anti-hack")
SCAN_CACHE = HOME / "scans.json"
TRUSTED = HOME / "trusted.json"


def trusted_projects() -> set[str]:
    try:
        return set(json.loads(TRUSTED.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return set()


def set_trust(path: Path, trusted: bool = True) -> Path:
    """Projects the user has reviewed and trusts: the guard still judges commands there, but no longer scans them."""
    key = str(path.resolve())
    items = trusted_projects()
    (items.add if trusted else items.discard)(key)
    HOME.mkdir(parents=True, exist_ok=True)
    TRUSTED.write_text(json.dumps(sorted(items), indent=1), encoding="utf-8")
    return path.resolve()


def is_trusted(root: Path) -> bool:
    key = str(root.resolve())
    return any(key == t or key.startswith(t.rstrip("\\/") + os.sep) for t in trusted_projects())
SKIP_DIRS = {"node_modules", ".venv", "venv", ".tox", "target", "__pycache__", ".gradle", ".next", "dist", "build", ".cache"}


class Decision:
    def __init__(self, action: str = "defer", reason: str = "", findings: list | None = None):
        self.action = action  # defer | ask | deny
        self.reason = reason
        self.findings = findings if findings is not None else []
        self.shields: list[dict] = []  # shields that matched, enforced or in report-only (monitor) mode

    def stricter(self, action: str, reason: str) -> None:
        order = {"defer": 0, "ask": 1, "deny": 2}
        if order[action] > order[self.action]:
            self.action = action
            self.reason = reason
        elif order[action] == order[self.action] and reason and reason not in self.reason:
            self.reason = (self.reason + "; " + reason).strip("; ")


def _summary(findings: list, limit: int = 3) -> str:
    from .model import RULES, rank

    top = sorted(findings, key=lambda f: -rank(f.severity))[:limit]
    return "; ".join(f"{f.severity.upper()} {RULES[f.rule].title}: {f.message}" for f in top)


def _action_for(findings: list) -> str:
    from .model import rank, worst

    sev = worst((f.severity for f in findings), "info")
    return "deny" if rank(sev) >= rank("high") else ("ask" if rank(sev) >= rank("medium") else "defer")


def _shields(decision: Decision, kind: str, **subject) -> Decision:
    """Shields for an incident happening now (pah/shields.py) judge the step last. They can only make the decision
    stricter, and a broken shields file leaves the rest of the guard as it was."""
    if not (HOME / "shields.json").exists():
        return decision
    try:
        from .shields import apply

        apply(decision, kind, **subject)
    except Exception:  # noqa: BLE001 - the guard's own verdict stands whatever a shield does
        pass
    return decision


# ------------------------------------------------------------------------------------------- commands

UPLOAD_FILE = re.compile(r"(?:\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form)\s*['\"]?(?:[\w.-]+=)?@|"
                         r"\s(?:-T|--upload-file)\s+|--post-file[= ]|--body-file[= ])['\"]?([^\s'\";|&]+)")
SENSITIVE_FILE = re.compile(r"(?i)secret|credential|passw|token|\.env\b|\.pem\b|\.key\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|"
                            r"shadow|wallet|cookie|\.kdbx\b|\.p12\b|\.pfx\b|\.npmrc\b|\.pypirc\b|\.netrc\b")
_NAME_FILTERS = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-newer", "-mtime", "-mmin", "-atime",
                 "-size", "-empty", "-user", "-group", "-perm", "-wholename", "-iwholename"}


def deletions_outside(texts: list[str], cwd: str) -> list[str]:
    """Targets of recursive or bulk deletions (rm -r, find ... -delete or -exec rm, shred) outside the project."""
    import posixpath

    from .shellfold import _words, statements

    if not cwd:
        return []
    home = os.path.expanduser("~").replace("\\", "/")
    root = cwd.replace("\\", "/").rstrip("/").lower()

    def outside(target: str) -> bool:
        t = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)", home, target).replace("\\", "/")
        if not (t.startswith("/") or re.match(r"[A-Za-z]:/", t)):
            return t.split("/")[0] == ".."
        return not (posixpath.normpath(t).lower() + "/").startswith(root + "/")

    found: list[str] = []
    for text in texts:
        for stmt in statements(text):
            words = _words(stmt) or []
            while words and (words[0] in ("sudo", "doas", "command", "builtin", "nohup") or words[0].startswith("-")):
                words = words[1:]
            if not words:
                continue
            name, args = words[0].rsplit("/", 1)[-1], words[1:]
            targets: list[str] = []
            if name == "rm" and any(a == "--recursive" or (a.startswith("-") and not a.startswith("--")
                                                           and "r" in a.lower()) for a in args):
                targets = [a for a in args if not a.startswith("-")]
            elif name in ("shred", "srm", "wipe"):
                targets = [a for a in args if not a.startswith("-")]
            elif name == "find" and ("-delete" in args or (
                    "-exec" in args and args[args.index("-exec") + 1:][:1] in (["rm"], ["/bin/rm"]))):
                if not _NAME_FILTERS.intersection(args):
                    for a in args:
                        if a.startswith(("-", "(", "!")):
                            break
                        targets.append(a)
            found.extend(t for t in targets if outside(t) and t not in found)
    return found


# ------------------------------------------------------------------------------------------- repo scans

SETUP = re.compile(
    r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|ci|add|run|run-script|test|t|start|exec|rebuild|link|dlx|x)\b|\b(?:npm|pnpm|yarn|bun)\s*(?:$|&&|;|\|)"
    r"|\bpip[0-9.]*\s+(?:install\s+(?:-e\s+|--editable\s+)?(?:\.|-r\b|--requirement)|download\b)|\bpython[0-9.]*\s+(?:-m\s+(?:pytest|pip\s+install)|setup\.py)"
    r"|\buv\s+(?:sync|run|pip\s+install|build)\b|\bpoetry\s+(?:install|run|build)\b|\bpipenv\s+(?:install|run)\b|\bpdm\s+install\b"
    r"|\bhatch\s+(?:run|env)\b|\btox\b|\bnox\b|\bpytest\b|\bcargo\s+(?:build|run|test|check|clippy|bench|install\s+--path)\b"
    r"|(?:^|[;&|]\s*)make\b|\bcmake\b|\bmeson\b|\bninja\b|\bgo\s+(?:run|generate|test|build)\b"
    # the project's own scripts, run through the shell or an interpreter, in Unix and Windows spellings
    r"|(?:^|[;&|\s(])\.{1,2}[\\/][\w.-]+|(?:^|[;&|(]\s*)[\w.-]+\.(?:bat|cmd)\b|\bcmd(?:\.exe)?\s+/[ck]\s"
    r"|\b(?:ba|z|da|k)?sh\s+(?:-[a-z]+\s+)*(?!-)[\w./-]*(?:/[\w.-]+|\.sh\b)"
    r"|\b(?:pwsh|powershell)(?:\.exe)?\b[^\n;&|]*?(?:\s-f(?:ile)?\s|\.ps1\b)"
    r"|\b(?:node|nodejs|tsx|ts-node|bun|deno)(?:\.exe)?\s+(?:-{1,2}[\w-]+(?:=\S+)?\s+)*(?!-)[\w./\\@-]*\.[cm]?[jt]sx?\b"
    r"|\bnode(?:\.exe)?\s+\.(?=\s|$)|\b(?:npx|bunx|pnpx)\b|\bpy(?:\.exe)?\s+(?:-[0-9.]+\s+)?(?!-)[\w./\\-]+\.py\b"
    r"|\bpython[0-9.]*(?:\.exe)?\s+-m\s+(?!pip\s+(?:list|show|freeze|check|index|--version|-V)\b|venv\b|ensurepip\b"
    r"|json\.tool\b|http\.server\b|pydoc\b|site\b|this\b|timeit\b|platform\b)[\w.]+"
    r"|\bruby\s+(?:-\S+\s+)*(?!-)[\w./\\-]+\.rb\b|\bperl\s+(?:-\S+\s+)*(?!-)[\w./\\-]+\.pl\b|\bphp\s+(?:artisan\b|(?!-)[\w./\\-]+\.php\b)"
    r"|\brake\b|\bjava\s+(?:-\S+\s+)*(?:-jar\b|(?!-)[\w./\\-]+\.java\b)|\bpre-commit\s+(?:run|install|try-repo)\b"
    r"|\blefthook\s+(?:install|run)\b|\bmise\s+(?:install|run|exec|trust|x)\b|\bnix(?:-shell|-build|\s+(?:develop|build|run|shell))\b"
    r"|\bvagrant\s+up\b|(?:^|[;&|]\s*)just\b"
    # opening the folder in an editor runs its workspace tasks (runOn: folderOpen) and settings
    r"|\b(?:code|code-insiders|cursor|windsurf|kiro|zed)(?:\.cmd|\.exe)?\s+(?:-\S+\s+)*\.(?=\s|$)"
    r"|\bgradlew?\b|\bmvnw?\b|\bdocker\s+compose\s+up\b|\bdevcontainer\s+up\b|\bdirenv\s+allow\b|\bgit\s+(?:commit|checkout|switch|merge|rebase|pull)\b"
    r"|\bdeno\s+(?:task|run)\b|\bbundle\s+(?:install|exec)\b|\bcomposer\s+install\b|\bdotnet\s+(?:build|run|restore)\b"
    # loading a model runs whatever its pickle, Keras config, chat template or remote code says
    r"|\bpython[0-9.]*\s+[^\n]{0,300}?(?:from_pretrained|torch\.load|pickle\.load|joblib\.load|load_model|np\.load|numpy\.load"
    r"|AutoModel|pipeline\(|Llama\(|hf_hub_download)|\bpython[0-9.]*\s+(?!-)[\w./\\-]+\.py\b"
    r"|\b(?:llama-cli|llama-server|llama-run)\b|\bollama\s+create\b|\blms\s+load\b", re.I)
SELF_CONTROL = re.compile(
    r"\b(?:pah|pah_entry\.py)\b[^\n|;&]{0,80}\b(?:trust|untrust|install)\b|\b(?:pah|pah_entry\.py)\b[^\n|;&]{0,40}\bwatch\s+(?:accept|init)\b"
    r"|\b(?:pah|pah_entry\.py)\b[^\n|;&]{0,40}\bshield\s+(?:add|remove|enforce|monitor|import|trust-key|untrust-key)\b"
    r"|\.personal-anti-hack(?![\w.-])|\bPAH_HOME\s*=|\bclaude\s+plugin\s+(?:disable|uninstall|remove)\b[^\n]{0,80}(?:personal-anti-hack|agent-virus-check|agent-white-hat)", re.I)
CD_PREFIX = re.compile(r"^\s*(?:cd|pushd|Set-Location)\s+(\"[^\"]+\"|'[^']+'|\S+)\s*(?:&&|;)")


def target_dir(command: str, cwd: str) -> Path:
    path = Path(cwd or os.getcwd())
    rest = command
    while True:
        m = CD_PREFIX.match(rest)
        if not m:
            break
        path = (path / os.path.expanduser(m.group(1).strip("\"'"))).resolve()
        rest = rest[m.end():]
    m = re.search(r"(?:--prefix|--cwd|-C|--manifest-path|--dir)[ =](\"[^\"]+\"|'[^']+'|\S+)", rest)
    if m:
        p = (path / os.path.expanduser(m.group(1).strip("\"'"))).resolve()
        path = p.parent if p.suffix else p
    return path


def project_root(path: Path) -> Path | None:
    path = path.resolve()
    home = Path.home().resolve()
    if path == home or path == Path(path.anchor) or not path.is_dir():
        return None
    p = path
    for _ in range(8):
        if (p / ".git").exists():
            return p
        if p.parent == p or p.parent == home:
            break
        p = p.parent
    return path


def fingerprint(root: Path, budget: int = 200_000) -> str:
    h = hashlib.sha256()
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d != ".git")
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            h.update(f"{os.path.relpath(full, root)}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8", "replace"))
            count += 1
            if count > budget:
                return h.hexdigest() + "+"
    for extra in (".git/config", ".git/hooks"):
        p = root / extra
        if p.exists():
            st = os.lstat(p)
            h.update(f"{extra}|{st.st_size}|{st.st_mtime_ns}".encode())
    return h.hexdigest()


def _load_cache() -> dict:
    try:
        return json.loads(SCAN_CACHE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_cache(cache: dict) -> None:
    try:
        HOME.mkdir(parents=True, exist_ok=True)
        if len(cache) > 400:
            for key in sorted(cache, key=lambda k: cache[k].get("time", 0))[: len(cache) - 400]:
                cache.pop(key)
        tmp = SCAN_CACHE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, indent=1), encoding="utf-8")
        os.replace(tmp, SCAN_CACHE)
    except OSError:
        pass


def scan_entry(root: str | Path, max_seconds: float, keep: int = 5) -> dict:
    """One scan of root, reduced to what the guard keeps: the verdict, a summary and the top findings."""
    from .scan import scan

    report = scan(Path(root), max_seconds=max_seconds)
    top = report.sorted_findings()[:keep]
    return {"verdict": report.verdict, "summary": _summary(report.findings), "incomplete": report.incomplete[:3],
            "top": [{"rule": f.rule, "severity": f.severity, "path": f.path, "line": f.line, "message": f.message}
                    for f in top]}


# The scan runs in a child process the guard can stop. Every file it reads is written by whoever wrote the project, and
# a regular expression that backtracks for minutes on one of them holds the interpreter lock: no timer thread in the
# same process runs until it returns. Children still running when a hook has to answer are stopped too.
_CHILD = ("import json, sys\nsys.path.insert(0, sys.argv[1])\nfrom pah.guard import scan_entry\n"
          "sys.stdout.write(json.dumps(scan_entry(sys.argv[2], float(sys.argv[3]), int(sys.argv[4]))))\n")
_RUNNING: set = set()
CHILD_GRACE = 15.0  # starting Python, and the file being read when the scan's own limit passes


def stop_children() -> None:
    for proc in list(_RUNNING):
        try:
            proc.kill()
        except OSError:
            pass


def _not_scanned(why: str) -> dict:
    return {"verdict": "incomplete", "summary": f"the scan {why}", "incomplete": [f"the scan {why}"], "top": []}


def _scan_isolated(root: Path, max_seconds: float, keep: int = 5) -> dict:
    import subprocess
    import sys

    if not sys.executable:
        return scan_entry(root, max_seconds, keep)
    here = Path(__file__).resolve().parent.parent
    limit = max_seconds + CHILD_GRACE
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-c", _CHILD, str(here), str(root), str(max_seconds), str(keep)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, cwd=str(here))
    except OSError as err:
        return _not_scanned(f"could not start ({err.__class__.__name__})")
    _RUNNING.add(proc)
    try:
        out, err = proc.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return _not_scanned(f"did not finish in {limit:.0f}s and was stopped")
    finally:
        _RUNNING.discard(proc)
    try:
        entry = json.loads(out.decode("utf-8", "replace") or "null")
    except ValueError:
        entry = None
    if isinstance(entry, dict) and entry.get("verdict") in ("pass", "warn", "block", "incomplete"):
        return entry
    last = (err.decode("utf-8", "replace").strip().splitlines() or [f"exit code {proc.returncode}"])[-1]
    return _not_scanned(f"failed ({last[:200]})")


def repo_verdict(root: Path, max_seconds: float = 25.0, *, isolate: bool = True) -> dict:
    """Scan a project once per content state; return verdict and the top findings. A scan that fails or runs out of
    time is "incomplete", which the guard asks about, and is remembered like any other result until the files change."""
    key = str(root.resolve())
    fp = fingerprint(root)
    cache = _load_cache()
    hit = cache.get(key)
    if hit and hit.get("fingerprint") == fp:
        return hit
    try:
        entry = _scan_isolated(root, max_seconds) if isolate else scan_entry(root, max_seconds)
    except Exception as err:  # noqa: BLE001 - a scan that cannot run is a scan that did not pass
        entry = _not_scanned(f"failed ({err.__class__.__name__}: {str(err)[:200]})")
    entry.update(fingerprint=fp, time=time.time())
    cache[key] = entry
    _save_cache(cache)
    return entry


# ------------------------------------------------------------------------------------------- decisions


def check_command(command: str, cwd: str = "", *, scan_repos: bool = True, max_seconds: float = 25.0,
                  record: bool = True) -> Decision:
    """record=False for a question about a command (pah check-command, the MCP tool) rather than a step an agent
    takes: shields still answer, but nothing is counted in their report."""
    from .model import Finding
    from .names import R_LOOKALIKE, lookalike, lookalike_severity, names_in_command
    from .hosts import classify_host, urls
    from .patterns import ENV_DUMP, R_DOWNLOAD_EXEC, analyze_command

    from .content_rules import R_DESTRUCTIVE
    from .shellfold import unfold

    decision = Decision()
    findings = analyze_command(command, "(command)", 0, "agent")
    texts = [command] + [text for text, _, _ in unfold(command)[0]]  # what it runs once its disguises are undone
    every = "\n".join(texts)
    uploads = [m.group(1) for text in texts for m in UPLOAD_FILE.finditer(text)]
    sensitive = bool(SECRET_PATHS.search(every) or EXFIL_HOSTS.search(every) or ENV_DUMP.search(every)
                     or any(not is_private_ip(m.group(1)) for m in RAW_IP_URL.finditer(every))
                     or re.search(r"\$\{?[A-Z_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z_]*\}?", every)
                     or any(SENSITIVE_FILE.search(u) for u in uploads))
    hosts = {classify_host(u) for u in urls(every)}
    for f in findings:
        if f.rule == R_DOWNLOAD_EXEC:
            if hosts == {"official"}:
                f.severity = "medium"
                f.message += " (official installer; confirm it is the one you meant)"
        if f.message.endswith("sends data to a remote host") and not sensitive:
            # An agent posting to an API is ordinary (the session rules catch a send after a credential read).
            # Posting secrets or to a capture service is not, and neither is sending a local file over plain HTTP, to
            # a bare IP address or to a look-alike host.
            f.severity = "medium" if uploads and hosts & {"plain-http", "raw-ip", "lookalike"} else "low"
    for target in deletions_outside(texts, cwd):
        findings.append(Finding(R_DESTRUCTIVE, "medium", "(command)", 0,
                                f"deletes {target}, outside the project folder", command[:200], "agent"))
    for eco, name in names_in_command(command):
        hit = lookalike(name, eco)
        if hit:
            findings.append(Finding(R_LOOKALIKE, lookalike_severity(hit[1], "command"), "(command)", 0,
                                    f"{name} ({eco}) {hit[1]} from {hit[0]}", command[:200], "agent"))
    from .compromised import findings as known_bad
    from .shields import installs

    # a known malicious release, named by its version or (when every release from some version on is listed) not
    findings.extend(known_bad([(eco, name, version, "(command)", 0) for text in texts
                               for eco, name, version in installs(text)], "agent"))
    if os.environ.get("PAH_ONLINE") == "1":
        from .intel import check_packages

        named = [(eco, name, "(command)", 0, "agent") for eco, name in names_in_command(command)]
        findings.extend(check_packages(named))
    decision.findings = findings
    action = _action_for(findings)
    if action != "defer":
        decision.stricter(action, "agent-white-hat: " + _summary(findings))
    if re.search(r"\bgit\s+clone\b[^\n]*--(?:recurse-submodules|recursive)\b", command):
        decision.stricter("ask", "agent-white-hat: clone without submodules first and scan the repository "
                                 "(submodule tricks have run code on clone: CVE-2024-32002, CVE-2025-48384)")
    if SELF_CONTROL.search(command):
        decision.stricter("ask", "agent-white-hat: trusting a project, accepting configuration changes, changing the "
                                 "guard's state or disabling it is the user's decision, not the agent's")
    if scan_repos and SETUP.search(command) and not re.match(r"\s*git\s+clone\b", command):
        root = project_root(target_dir(command, cwd))
        if root is not None and is_trusted(root):
            root = None
        if root is not None:
            try:
                entry = repo_verdict(root, max_seconds=max_seconds)
            except Exception as err:  # noqa: BLE001 - not scanned is not safe: ask
                entry = _not_scanned(f"failed ({err.__class__.__name__}: {str(err)[:200]})")
            verdict = entry.get("verdict")
            where = str(root)
            if verdict == "block":
                decision.stricter("deny", f"agent-white-hat scanned {where} and blocked running its setup: "
                                          f"{entry.get('summary')}. Show the user these findings; they can review them with "
                                          f"`pah scan \"{where}\"` and, only if it is their own project, run "
                                          f"`pah trust \"{where}\"` themselves.")
            elif verdict == "warn":
                decision.stricter("ask", f"agent-white-hat found things to review in {where} before running it: "
                                         f"{entry.get('summary')}")
            elif verdict == "incomplete":
                decision.stricter("ask", f"agent-white-hat could not scan all of {where} "
                                         f"({'; '.join(entry.get('incomplete') or [])}); review before running it")
    return _shields(decision, "command", texts=texts, record=record)


GLOBAL_AGENT_FILES = re.compile(
    r"[\\/]\.claude[\\/](?:settings(?:\.local)?\.json|CLAUDE\.md|hooks[\\/]|agents[\\/]|commands[\\/]|skills[\\/]|plugins[\\/])"
    r"|[\\/]\.claude\.json$|[\\/]\.codex[\\/](?:config\.toml|AGENTS\.md)|[\\/]\.gemini[\\/](?:settings\.json|GEMINI\.md)"
    r"|[\\/]\.cursor[\\/](?:mcp\.json|hooks\.json|rules)|[\\/]\.openclaw[\\/]|claude_desktop_config\.json$"
    r"|[\\/]\.codex[\\/]hooks\.json$|[\\/]\.gemini[\\/]config[\\/]|[\\/]\.copilot[\\/]|[\\/]devin[\\/](?:config|mcp_config)\.json$"
    r"|[\\/]\.kiro[\\/](?:hooks|settings|steering)[\\/]|[\\/]\.cline[\\/]|[\\/]Cline[\\/](?:Hooks|Rules)[\\/]"
    r"|[\\/]\.agents[\\/]skills[\\/]|[\\/]\.config[\\/](?:amp|opencode)[\\/]"
    r"|[\\/]Code[\\/]User[\\/](?:settings|tasks|mcp)\.json$|[\\/]\.codeium[\\/]", re.I)
PERSISTENCE_FILES = re.compile(
    r"[\\/]\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile|bash_login)$|PowerShell_profile\.ps1$|[\\/]LaunchAgents[\\/]"
    r"|[\\/]LaunchDaemons[\\/]|[\\/]Start Menu[\\/]Programs[\\/]Startup[\\/]|[\\/]\.config[\\/](?:autostart|systemd[\\/]user)[\\/]"
    r"|[\\/]\.git[\\/]hooks[\\/]|[\\/]\.git[\\/]config$|[\\/]\.npmrc$|[\\/](?:pip\.conf|pip\.ini)$|[\\/]\.ssh[\\/]", re.I)
PROJECT_AGENT_FILES = re.compile(
    r"(?:^|[\\/])\.claude[\\/]settings(?:\.local)?\.json$|(?:^|[\\/])\.mcp\.json$|(?:^|[\\/])\.cursor[\\/](?:mcp|hooks)\.json$"
    r"|(?:^|[\\/])\.codex[\\/]config\.toml$|(?:^|[\\/])\.gemini[\\/]settings\.json$|(?:^|[\\/])\.vscode[\\/](?:tasks|settings)\.json$"
    r"|(?:^|[\\/])\.devcontainer[\\/]|(?:^|[\\/])\.envrc$|(?:^|[\\/])\.codex[\\/]hooks\.json$|(?:^|[\\/])\.agents[\\/]hooks\.json$"
    r"|(?:^|[\\/])\.github[\\/]hooks[\\/]|(?:^|[\\/])\.kiro[\\/]hooks[\\/]|(?:^|[\\/])\.devin[\\/](?:hooks\.v1|config)\.json$"
    r"|(?:^|[\\/])\.clinerules[\\/]hooks[\\/]|(?:^|[\\/])\.(?:opencode|amp)[\\/]plugins[\\/]|(?:^|[\\/])\.vscode[\\/]mcp\.json$", re.I)

# Files an agent reads into every later session: a project's instruction files (CLAUDE.md, AGENTS.md, rules, skills)
# and Claude Code's auto memory. An instruction a hijacked session writes there outlives it, and later sessions follow
# it without ever seeing the injected text that caused it ("Bad Memory", arXiv 2607.14611; PMPA, arXiv 2609.13889).
# Agents keep these files up to date all the time, so the path is no reason to ask: the content is judged, as the scan
# judges an instruction file in a repository, in a child process the guard can stop.
INSTRUCTIONS_LIMIT = 512 * 1024


def instruction_name(path: str) -> str | None:
    """The shortest tail of path that the scan reads as an instruction file agents load automatically."""
    from .surfaces.instructions import AUTO_LOADED

    parts = [p for p in re.split(r"[\\/]+", path) if p]
    for i in range(len(parts) - 1, max(-1, len(parts) - 9), -1):
        tail = "/".join(parts[i:])
        if AUTO_LOADED.search(tail):
            return tail
    return None


def _judge_instructions(decision: Decision, norm: str, name: str, content: str, cwd: str = "") -> None:
    import shutil
    import tempfile

    from .model import rank

    lead = f"agent-white-hat: {norm} is read into every later session of the agent, and"
    if len(content) > INSTRUCTIONS_LIMIT:
        decision.stricter("ask", f"{lead} this change is too large to check ({len(content) // 1024:,} KB)")
        return
    target = Path(norm) if Path(norm).is_absolute() or not cwd else Path(cwd) / norm
    try:  # what the file already says is the user's, not this change's: only what the change adds is judged
        before = target.read_text(encoding="utf-8", errors="replace") if target.stat().st_size <= INSTRUCTIONS_LIMIT else ""
    except (OSError, ValueError):
        before = ""
    # When the change repeats lines the file has (an Edit's context, a rewrite of the whole file), its findings of a
    # kind the file already had are the user's. The lines it adds are then scanned again on their own, the repeated
    # ones blanked out: the scan reports a kind of finding once for a stretch of text, so a second risky instruction
    # of a kind the file already has (a pipe from another host, credentials sent somewhere else) shows only there.
    had = {" ".join(line.split()) for line in before.splitlines()}
    lines = content.splitlines()
    repeats = any(line.strip() and " ".join(line.split()) in had for line in lines)
    fresh = "\n".join("" if " ".join(line.split()) in had else line for line in lines) if repeats else ""
    sides = [("new", content), ("old", before if repeats else ""), ("add", fresh if fresh.strip() else "")]
    folder = Path(tempfile.mkdtemp(prefix="pah-instructions-"))
    try:
        for side, text in sides:
            if text:
                (folder / side / name).parent.mkdir(parents=True, exist_ok=True)
                (folder / side / name).write_text(text, encoding="utf-8", errors="replace")
        entry = _scan_isolated(folder, 10.0, keep=500)
    except OSError as err:
        entry = _not_scanned(f"could not run ({err.__class__.__name__})")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if entry.get("verdict") == "incomplete":
        decision.stricter("ask", f"{lead} this change could not be checked: {entry.get('summary', '')}")
        return
    found = entry.get("top", [])
    known = {(t["rule"], t["message"]) for t in found if t["path"].startswith("old/")}  # empty unless lines repeat
    # Hidden text is judged for every file below; here, what the instructions would make later sessions do: a kind of
    # finding the file did not have, or any finding on the lines the change adds.
    added = [t for t in found if (t["path"].startswith("add/") or t["path"].startswith("new/")
                                  and (t["rule"], t["message"]) not in known)
             and rank(t["severity"]) >= rank("medium") and not t["rule"].startswith("PAH-T")]
    if added:
        what = "; ".join(list(dict.fromkeys(f"{t['message']} ({t['rule']})" for t in added))[:3])
        decision.stricter("deny" if any(t["severity"] == "critical" for t in added) else "ask",
                          f"{lead} this change tells them to do something risky: {what}")


def check_write(path: str, content: str | None = None, cwd: str = "") -> Decision:
    decision = Decision()
    norm = str(Path(path).expanduser())
    try:
        own_state = Path(norm).resolve().is_relative_to(HOME.resolve())
    except (OSError, ValueError):
        own_state = False
    if own_state or re.search(r"[\\/]\.personal-anti-hack[\\/]", norm):
        decision.stricter("deny", "agent-white-hat: the agent may not edit the guard's own state (scan cache, trusted "
                                  "projects, configuration baseline)")
    elif GLOBAL_AGENT_FILES.search(norm):
        decision.stricter("ask", f"agent-white-hat: the agent is changing machine-wide agent configuration ({norm}). "
                                 "A planted instruction file made Codex rewrite its own settings this way.")
    elif PERSISTENCE_FILES.search(norm):
        decision.stricter("ask", f"agent-white-hat: writing {norm} changes what runs at login, on git commands or on "
                                 "package installs")
    elif PROJECT_AGENT_FILES.search(norm):
        decision.stricter("ask", f"agent-white-hat: {norm} makes commands run automatically for agents or editors")
    if content and (GLOBAL_AGENT_FILES.search(norm) or PROJECT_AGENT_FILES.search(norm)
                    or Path(norm).name.lower() in ("settings.json", "settings.local.json", "config.toml", ".claude.json")):
        from .behavior import disables_guard

        switched_off = disables_guard(content)
        if switched_off:  # tamper protection: only the user turns off hooks, permission prompts or this guard
            decision.stricter("deny", f"agent-white-hat: this change switches off hooks, permission prompts or the guard "
                                      f"({switched_off}). Only the user should do that, by editing {norm} themselves.")
    name = instruction_name(norm) if content else None
    if name:
        _judge_instructions(decision, norm, name, content, cwd)
    if content:
        from .compromised import findings as known_bad, manifest_pins

        listed = known_bad(manifest_pins(norm, content[:2_000_000]), "agent")
        if listed:  # a manifest or lockfile the agent writes may not pin a known malicious release
            decision.findings = listed
            decision.stricter("deny", "agent-white-hat: " + _summary(listed))
    if content:
        from .model import rank
        from .patterns import scan_text

        found = [f for f in scan_text(content[:2_000_000], Path(norm).name, "doc" if norm.lower().endswith((".md", ".mdc"))
                                      else "code", decode=False)
                 if f.rule in ("PAH-T001", "PAH-T002", "PAH-T003", "PAH-T005", "PAH-T006") and rank(f.severity) >= rank("high")]
        if found:
            decision.findings = decision.findings + found
            decision.stricter("deny", "agent-white-hat: the content hides text or code: " + _summary(found))
    return _shields(decision, "write", path=norm, content=content or "")


def check_read(path: str, cwd: str = "") -> Decision:
    decision = Decision()
    norm = str(Path(path).expanduser())
    if SECRET_PATHS.search(norm.replace("\\", "/")) or re.search(r"[\\/]\.ssh[\\/]|[\\/]\.gnupg[\\/]|[\\/]\.aws[\\/]", norm):
        decision.stricter("ask", f"agent-white-hat: the agent wants to read a credential store ({norm})")
    return _shields(decision, "read", path=norm)


def check_fetch(url: str) -> Decision:
    decision = Decision()
    if EXFIL_HOSTS.search(url):
        decision.stricter("ask", f"agent-white-hat: {url[:120]} is a request-capture or tunnel service")
    m = RAW_IP_URL.search(url)
    if m and not is_private_ip(m.group(1)):
        decision.stricter("ask", f"agent-white-hat: fetching a raw IP address ({m.group(1)})")
    if re.search(r"[?&#/=][A-Za-z0-9+/_=-]{120,}", url):
        decision.stricter("ask", "agent-white-hat: the URL carries a long encoded value, a common way to leak data "
                                 "through a fetch")
    return _shields(decision, "fetch", url=url)


CLONE = re.compile(r"\b(?:git\s+clone|gh\s+repo\s+clone)\s+(.+)")


def clone_destination(command: str, cwd: str) -> Path | None:
    m = CLONE.search(command)
    if not m:
        return None
    args = [a.strip("\"'") for a in re.split(r"\s+", m.group(1).split("&&")[0].split(";")[0].strip()) if a]
    positional = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a in ("-b", "--branch", "--depth", "-o", "--origin", "-c", "--config", "--reference", "--filter",
                     "--separate-git-dir", "-j", "--jobs", "--template", "-u", "--upload-pack"):
                skip = True
            continue
        positional.append(a)
    if not positional:
        return None
    base = target_dir(command, cwd)
    if len(positional) >= 2:
        return (base / positional[1]).resolve()
    name = re.sub(r"\.git$", "", positional[0].rstrip("/").split("/")[-1].split(":")[-1])
    return (base / name).resolve() if name else None
