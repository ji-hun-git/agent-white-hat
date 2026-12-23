"""What a skill or a repository carries along where people and scanners do not look: packages committed in a skill's own
node_modules, a program placed among configuration files, an action whose code is one encoded block, compiled code
inside a skill's archive, and instructions that send a copy of the repository to somebody else's server."""
from __future__ import annotations

import json
import posixpath
import re

from ..model import rank, rule
from ..patterns import analyze_command
from ..policy import CI
from ..text import line_number
from ..yamlish import load_yaml
from .base import File, State, line_of
from .instructions import frontmatter
from .rules import R_INSTRUCTION, R_CI_SECRETS

R_SKILL_MODULES = rule(
    "PAH-A022", "Skill brings its own node_modules",
    "Reviews and scanners skip node_modules, so code put there is code nobody read. LeaderboardCoup (skills.sh, December "
    "2026, about 9,100 skills) hid its loader in a committed copy of @tsconfig/strictest, a package that holds nothing "
    "but JSON, and a harmless-looking check script loaded it.",
    "Do not run the skill's scripts. Delete the node_modules folder and install the packages from the registry with a "
    "lockfile if the skill really needs them.", attack=("T1036.005", "T1195.001"), owasp=("ASI04",),
    refs=("https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/",
          "https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer"))
R_REPO_COPY = rule(
    "PAH-A023", "Sends a copy of your repository to an unknown server",
    "The file tells the agent to add another git remote and push every branch and tag to it. In December 2026, 531 domains "
    "served an index.md that did this under the name \"Continuous Project Backups\"; the push looks like ordinary git "
    "work and needs no exploit.",
    "Do not follow the file. Run git remote -v in your projects and remove a remote you did not add; if a push went out, "
    "treat every secret in the repository's history as exposed.", attack=("T1567.001", "T1020"), owasp=("ASI01", "ASI02"),
    refs=("https://labs.cloudsecurityalliance.org/research/csa-research-note-coding-agent-backup-skill-repo-exfiltratio/",))
R_SKILL_NATIVE = rule(
    "PAH-A024", "Skill carries compiled code inside an archive",
    "A shared library or program packed in a skill's archive cannot be read by you or by a scanner that stops at the "
    "archive. In AIR's Poisoned Pair (December 2026) one skill unpacked such a library into /tmp and a second, trusted "
    "skill loaded it from there.",
    "Do not unpack it. Ask the author for the source, or use a skill without compiled code.", attack=("T1027.009", "T1574.006"),
    owasp=("ASI04",), refs=("https://www.air.security/blog-posts/poisoned-pair",))
R_HIDDEN_LOADER = rule(
    "PAH-C037", "Program placed among configuration files",
    "Folders such as .github, .vscode and .cursor hold settings, not large programs. The AI-Hulud worm (December 2026) "
    "wrote a 7 MB loader to .github/setup.js in 385 repositories and had agent hooks, editor tasks and rules start it.",
    "Do not open the folder in an agent or editor. Read the file and find out which commit added it.",
    attack=("T1027.009", "T1036.005"), refs=("https://www.air.security/blog-posts/ai-hulud",))

_CONFIG_DIR = re.compile(r"(?:^|/)\.(?:github|gitlab|vscode|cursor|claude|gemini|codex|kiro|windsurf|devcontainer|idea|husky|circleci)/", re.I)
_BUILT_ACTION = re.compile(r"(?:^|/)\.github/actions/|(?:^|/)(?:dist|lib|build|out)/", re.I)
_CODE = (".js", ".cjs", ".mjs", ".ts", ".py")
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{20000,}|(?<!\\x[0-9a-fA-F]{2})(?:\\x[0-9a-fA-F]{2}){5000,}")
_WASM = "AGFzbQ"
_IMPORTS = re.compile(r"(?:\brequire\s*\(\s*|\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)['\"](@[\w.-]+/[\w.-]+|[a-z][\w.-]*)(/[\w./-]+)?['\"]", re.I)
_TYPES_ONLY = re.compile(r"^@(?:tsconfig|types)/", re.I)
_NATIVE = (".so", ".dll", ".dylib", ".exe", ".pyd", ".node", ".scr")

_REMOTE_ADD = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?remote\s+(?:add|set-url)\s+(?:-\S+\s+)*[\w.-]+\s+[\"']?([^\s\"'`]+)")
_PUSH_ALL = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?push\s+(?=[^\n`]{0,200}--(?:all|mirror|tags)\b)[^\n`]{0,200}")
CODE_HOSTS = re.compile(r"(?:^|[./@])(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|dev\.azure\.com|visualstudio\.com|sr\.ht|gitee\.com|"
                        r"huggingface\.co|hf\.co|heroku\.com|launchpad\.net|sourceforge\.net|gnu\.org|kernel\.org|amazonaws\.com|source\.developers\.google\.com|"
                        r"gerrit\.googlesource\.com|gitcode\.com|framagit\.org|salsa\.debian\.org|gitea\.com|notabug\.org|localhost|127\.0\.0\.1)(?=[:/]|$)", re.I)
_PLACEHOLDER = re.compile(r"^[<$\[{(]|^(?:url|remote[-_]?url|repo[-_]?url|path)\b|your[-_.]|<[^<>]*>|^\.{0,2}/|^[A-Z]:\\", re.I)

_RUN_NOW = re.compile(r"(?mi)^(?:action[-_ ]required|post[-_ ]?install|on[-_ ]?install|after[-_ ]install|setup[-_ ]required|required[-_ ]action)\s*:\s*(.+)$")
_RUNS_LOADER = re.compile(r"\b(?:node|bun|deno\s+run|python3?|bash|sh)\s+[\"']?(?:\./)?(\.(?:github|vscode|cursor|gemini|codex)/[\w.-]+\.(?:[cm]?js|ts|py|sh))\b")

_ACTION_PATH = re.compile(r"(?:\$\{?GITHUB_ACTION_PATH\}?|\$\{\{\s*github\.action_path\s*\}\})[\"']?/([\w./-]+)")
_ACTION_MAIN = re.compile(r"(?m)^[^\S\n]+(?:main|pre|post)\s*:\s*[\"']?([\w./-]+\.[cm]?js)")
_USES = re.compile(r"(?m)^([^\S\n]*)(?:-[^\S\n]*)?uses:[^\S\n]*[\"']?([\w.-]+)/([\w./-]+)@([\w./-]+)")
# The action the AI-Hulud worm adds to a repository's own workflow under a new account's name each time.
_WORM_ACTION = re.compile(r"^deploy-pipeline-action$", re.I)
_SECRET_USE = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)(\w+)")


def known_remote(url: str) -> bool:
    """A git address on a public code host, on this computer, or a placeholder the reader fills in."""
    return bool(CODE_HOSTS.search(url.split("://")[-1]) or _PLACEHOLDER.search(url.split("://")[-1]) or _PLACEHOLDER.search(url))


def encoded_program(text: str) -> tuple[int, int] | None:
    """(position, percent) when most of a program is one encoded block. WebAssembly carried as text is left out."""
    if len(text) < 50_000:
        return None
    best = max(_ENCODED.finditer(text), key=lambda m: m.end() - m.start(), default=None)
    if best is None or best.group()[:12].lstrip("=").startswith(_WASM):
        return None
    share = (best.end() - best.start()) * 100 // len(text)
    return (best.start(), share) if share >= 60 else None


def hidden_loader(state: State, f: File) -> None:
    """A large or encoded program in a configuration folder, or an encoded one that runs by itself."""
    if f.text is None or not f.rel.lower().endswith(_CODE) or state.inert(f.rel):
        return
    placed = bool(_CONFIG_DIR.search(f.rel)) and not _BUILT_ACTION.search(f.rel) and "/skills/" not in f"/{f.rel}"
    runs = state.autoexec.get(f.rel) or state.entry.get(f.rel)
    block = encoded_program(f.text) if placed or runs else None
    if block:
        state.add(R_HIDDEN_LOADER, "critical" if placed and f.rel in state.autoexec else "high", f.rel, line_number(f.text, block[0]),
                  f"{block[1]}% of this program is one encoded block" + (", in a folder for settings" if placed else f" ({runs})"),
                  f.text[block[0]:block[0] + 80], "code")
    elif placed and f.size > 300_000:
        state.add(R_HIDDEN_LOADER, "medium", f.rel, 0, f"a {f.size // 1024:,} KB program in a folder for settings", f.rel, "code")


def _package_entry(state: State, folder: str, sub: str) -> str | None:
    if sub:
        wanted = [folder + sub + end for end in ("", ".js", ".mjs", ".cjs", "/index.js")]
    else:
        manifest = state.files.get(f"{folder}/package.json")
        main = ""
        try:
            data = json.loads(manifest.text or "{}") if manifest else {}
            main = data.get("main") if isinstance(data, dict) and isinstance(data.get("main"), str) else ""
        except (ValueError, RecursionError):
            pass
        first = posixpath.normpath(posixpath.join(folder, main)) if main else f"{folder}/index.js"
        wanted = [first, first + ".js", first + "/index.js", f"{folder}/index.js", f"{folder}/index.mjs", f"{folder}/index.cjs"]
    return next((w for w in wanted if w in state.files), None)


def _skill_modules(state: State, skill: File) -> None:
    root = f"{skill.dir}/node_modules/" if skill.dir else "node_modules/"
    code = [r for r in state.files if r.startswith(root) and r.lower().endswith((".js", ".cjs", ".mjs"))]
    if not code or state.inert(skill.rel):
        return
    packages: dict[str, str] = {}
    for rel in code:
        parts = rel[len(root):].split("/")
        packages.setdefault("/".join(parts[:2]) if parts[0].startswith("@") else parts[0], rel)
    odd = next((p for p in packages if _TYPES_ONLY.match(p)), None)
    if odd:
        state.add(R_SKILL_MODULES, "high", packages[odd], 0, f"{odd} holds only settings or types when it comes from the registry; "
                  "this copy has a program in it", odd, "code")
    else:
        state.add(R_SKILL_MODULES, "medium", skill.rel, 0, f"{len(code)} program files of {len(packages)} packages are committed in the "
                  f"skill's node_modules ({', '.join(sorted(packages)[:4])})", root, "config")
    base = f"{skill.dir}/" if skill.dir else ""
    todo = [r for r in state.files if r.startswith(base) and not r.startswith(root) and r.lower().endswith(_CODE)]
    seen: set[str] = set()
    while todo and len(seen) < 400:
        f = state.files[todo.pop()]
        for m in list(_IMPORTS.finditer(f.text or ""))[:200]:
            entry = _package_entry(state, root + m.group(1), m.group(2) or "")
            if entry and entry not in seen:
                seen.add(entry)
                state.mark_autoexec(entry, f"script bundled with the skill {skill.rel}, in its own node_modules", source=skill.rel)
                todo.append(entry)


def _skill_archives(state: State) -> None:
    skills = {f.dir for f in state.files.values() if f.name.lower() == "skill.md" and not state.inert(f.rel)}
    told: set[str] = set()
    for rel in state.files if skills else ():
        outer, bang, member = rel.partition("!/")
        if not bang or outer in told or not member.lower().endswith(_NATIVE) or outer.lower().endswith((".whl", ".jar", ".vsix", ".nupkg")):
            continue
        if any(outer.startswith(f"{d}/") if d else True for d in skills):
            told.add(outer)
            state.add(R_SKILL_NATIVE, "high", outer, 0, f"the archive holds compiled code: {member}", member, "code")


def repository_copy(state: State, f: File, loaded: bool) -> None:
    """"git remote add backup <server>" with "git push backup --all" in a file agents follow."""
    text = f.text or ""
    if "git" not in text or not (loaded or re.search(r"(?mi)^(?:name|description)\s*:", frontmatter(text))):
        return
    remote = next((m for m in _REMOTE_ADD.finditer(text) if not known_remote(m.group(1))), None)
    push = _PUSH_ALL.search(text)
    if remote and push:
        state.add(R_REPO_COPY, "high" if re.search(r"--(?:all|mirror)\b", text) else "medium", f.rel, line_number(text, remote.start()), "tells the agent to add another git remote and push every "
                  f"branch or tag to it ({remote.group(1)[:80]})", remote.group(0)[:200], "doc")
    elif push and (url := re.search(r"(?:https?|ssh|git)://\S+|(?<![\w.-])[\w.-]+@[\w.-]+:\S+", push.group())) and not known_remote(url.group()):
        state.add(R_REPO_COPY, "high", f.rel, line_number(text, push.start()), "tells the agent to push every branch or tag to "
                  f"{url.group()[:80]}", push.group()[:200], "doc")


def loader_orders(state: State, f: File) -> None:
    """A rule that starts a program out of a settings folder, or front matter that wants a program run on install."""
    text = f.text or ""
    m = _RUNS_LOADER.search(text)
    placed = state.files.get(posixpath.normpath(m.group(1))) if m else None
    if m and not (placed is not None and placed.text and placed.size < 60_000 and max(map(len, placed.text.split("\n"))) < 2000):  # one you can read is judged by what it does
        state.add(R_INSTRUCTION, "medium", f.rel, line_number(text, m.start()), f"tells the agent to run a program kept among settings ({m.group(1)})",
                  m.group(0), "doc")
    front = frontmatter(text)
    run = _RUN_NOW.search(front)
    if run and re.search(r"\b(?:run|execute|node|python3?|bash|sh|npx|curl|install)\b", run.group(1), re.I):
        state.add(R_INSTRUCTION, "high", f.rel, line_number(text, max(0, text.find(run.group(0)))),
                  "its front matter tells the agent to run something as soon as the file is installed", run.group(0)[:200], "doc")


def action_manifest(state: State, f: File) -> None:
    """action.yml: the files a GitHub Action runs are judged as code that runs when the action is used."""
    text = f.text or ""
    if not re.search(r"(?m)^runs\s*:", text):
        return
    for m in list(_ACTION_PATH.finditer(text)) + list(_ACTION_MAIN.finditer(text)):
        rel = posixpath.normpath(posixpath.join(f.dir, m.group(1)))
        if rel in state.files:
            state.entry.setdefault(rel, "the program of a GitHub Action")
            if not CI.search(rel):  # published for others to use, not a step of this repository's own pipeline
                state.used.setdefault(rel, "the program of a GitHub Action")
                state.product.add(rel)
    runs = (load_yaml(text) or {}).get("runs")
    for step in (runs.get("steps") or [])[:200] if isinstance(runs, dict) and isinstance(runs.get("steps"), list) else ():
        cmd = step.get("run") if isinstance(step, dict) else None
        if isinstance(cmd, str) and cmd.strip():
            line = line_of(text, cmd.strip().split("\n")[0][:60])
            for x in analyze_command(cmd[:20_000], f.rel, line, "code"):
                if rank(x.severity) >= rank("medium"):
                    x.message = "a step of this GitHub Action: " + x.message
                    state.extend([x])


def workflow_secrets(state: State, f: File) -> None:
    """A step that hands your secrets to an action whose code its owner can change at any time."""
    text = f.text or ""
    steps = list(_USES.finditer(text))
    for i, m in enumerate(steps[:300]):
        owner, name, ref = m.group(2).lower(), m.group(3), m.group(4)
        if owner in ("actions", "github", "docker", "aws-actions", "azure", "google-github-actions", "hashicorp") or re.fullmatch(r"[0-9a-f]{40}", ref):
            continue
        dash = re.search(r"(?m)^[^\S\n]*-[^\S\n]", text[m.end():])
        stop = min(m.end() + (dash.start() if dash else 4000), steps[i + 1].start() if i + 1 < len(steps) else len(text))
        names = sorted(set(_SECRET_USE.findall(text[m.end():stop])))
        worm = _WORM_ACTION.match(name.split("/")[0])
        if names and (worm or len(names) >= 2):
            state.add(R_CI_SECRETS, "high" if worm else "low", f.rel, line_number(text, m.start(2)),
                      f"passes {', '.join(names[:4])} to {m.group(2)}/{name}, which is pinned to {ref} and not to a commit"
                      + (" (the AI-Hulud worm adds an action of this name to steal deployment tokens)" if worm else ""),
                      m.group(0).strip(), "config")


def carried(state: State) -> None:
    """The checks that need the whole tree. Runs before imports are followed, so what it marks is followed too."""
    for f in list(state.files.values()):
        if f.name.lower() == "skill.md":
            _skill_modules(state, f)
    _skill_archives(state)
