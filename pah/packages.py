"""Package-manager and build surfaces: npm, Python, Rust and build tools.

These are the places where `npm install`, `pip install`, `pytest`, `cargo build`, `make` or opening a project in an
IDE runs code from the repository before anyone reads it.
"""
from __future__ import annotations

import posixpath
import re
import shlex

from .goeson import git_hook
from .lazyre import lazy
from .model import bump, rule
from .names import R_LOOKALIKE, lookalike, lookalike_severity, normalize, requirement_names
from .content_rules import R_DECODE_EXEC, R_DOWNLOAD_EXEC
from .hosts import OFFICIAL_REGISTRIES, USER_CONTENT_HOSTS, classify_host, host_of
from .patterns import analyze_command
from .surfaces import File, State, key_lines, line_of, load_jsonc, load_toml
from .text import a_dict, a_list, in_comment, line_number

R_LIFECYCLE = rule(
    "PAH-P001", "Install-time script",
    "npm runs preinstall/install/postinstall/prepare scripts on `npm install`; most npm malware (dependency confusion "
    "beacons, Shai-Hulud) runs from here. A repository's own scripts still run under npm 12.",
    "Read the script and the files it runs, or install with --ignore-scripts.", attack=("T1059", "T1195.002"),
    refs=("https://docs.npmjs.com/cli/v12/using-npm/scripts",))
R_URL_DEP = rule(
    "PAH-P002", "Dependency fetched from a URL or git",
    "Dependencies from a URL or git bypass the registry, so no scanner saw them; PhantomRaven's 126 packages showed "
    "'0 dependencies' and pulled payloads from HTTP URLs at install.",
    "Depend on a published, pinned version.", attack=("T1195.001",),
    refs=("https://www.koi.ai/blog/phantomraven-npm-malware-hidden-in-invisible-dependencies",))
R_LOCK_OFF_REGISTRY = rule(
    "PAH-P003", "Lockfile installs from outside the registry",
    "npm installs locked dependencies from their recorded `resolved` URL, so a lockfile that points elsewhere swaps "
    "the code behind familiar names.", "Regenerate the lockfile from the official registry.", attack=("T1195.001",))
R_REGISTRY_CFG = rule(
    "PAH-P004", "Project config changes where packages come from",
    "Registry and index settings committed to a repository (.npmrc, .yarnrc.yml, pip.conf, requirements, pyproject, "
    ".cargo/config) redirect every install made in it; agents almost never notice (Bagmar & Saraf, 2026).",
    "Remove the setting unless it points at a registry you control.", attack=("T1195.001",), owasp=("LLM03",),
    refs=("https://arxiv.org/abs/2607.15143",))
R_GYP = rule(
    "PAH-P005", "node-gyp runs a command while building",
    "binding.gyp `<!(...)` expansions run shell commands during `npm install`, with no install script to see; "
    "Phantom Gyp spread through 57 packages this way.", "Read the expanded commands.", attack=("T1059",),
    refs=("https://snyk.io/blog/node-gyp-supply-chain-compromise-self-propagating-npm-worm-binding-gyp",))
R_PM_RUNS_REPO = rule(
    "PAH-P006", "Package manager runs a file from the repository",
    "yarnPath, .pnpmfile.cjs, bunfig preload and .npmrc script-shell/node-options make every install or script in the "
    "repository execute repository code first.", "Read the file it points at.", attack=("T1574",))
R_PTH = rule(
    "PAH-P008", "Python code that runs at interpreter start",
    "Lines starting with `import` in a .pth file, and sitecustomize/usercustomize modules, run whenever Python starts "
    "once installed (the LiteLLM compromise).", "Remove them unless you know why they exist.", attack=("T1546",),
    refs=("https://futuresearch.ai/blog/litellm-pypi-supply-chain-attack/",))
R_PY_BUILD = rule(
    "PAH-P010", "Custom Python build backend in the repository",
    "An in-tree build backend runs repository code on `pip install` and even `pip download`.",
    "Read the backend module.", attack=("T1059",))
R_CARGO = rule(
    "PAH-P011", "Cargo runs repository code",
    "build.rs and proc macros run on `cargo build` and when rust-analyzer opens the project; .cargo/config can swap the "
    "compiler, linker or runner for a repository script.", "Read build.rs and .cargo/config before building or opening.",
    attack=("T1059", "T1574"), refs=("https://rust-analyzer.github.io/book/security.html",))
R_MAKE_SHELL = rule(
    "PAH-P012", "Makefile runs a command when it is read",
    "$(shell ...) outside recipes runs as soon as make reads the Makefile, before any target.",
    "Read the command.", attack=("T1059",))
R_WRAPPER = rule(
    "PAH-P013", "Build wrapper downloads from an unofficial host",
    "gradlew/mvnw download and run the build tool from distributionUrl; pointing it elsewhere runs any code.",
    "Use the official distribution URL and verify the checksum.", attack=("T1195.002",))
R_GUARDS_OFF = rule(
    "PAH-P019", "Project switches off the package manager's install protections",
    "npm 12 (July 2026) stopped running dependencies' install scripts and fetching git or URL dependencies by default; "
    "pnpm 11 and Yarn 4.14 block build scripts, and npm, pnpm, Yarn and Bun can hold back versions published in the "
    "last few days. A project's .npmrc, pnpm-workspace.yaml, .yarnrc.yml or bunfig.toml overrides your own settings "
    "for every install in that folder, so one line turns those protections back off.",
    "Remove the setting, or allow only the packages that need it (npm approve-scripts, allowBuilds).",
    attack=("T1195.002",), refs=("https://github.blog/changelog/2026-07-08-npm-install-time-security-and-gat-bypass2fa-deprecation",
                                 "https://pnpm.io/supply-chain-security"))
R_BIN_SHADOW = rule(
    "PAH-P020", "Package installs a command named like a system tool",
    "A package's bin entry named git, curl, node, python, ssh, sudo or claude lands in node_modules/.bin, which comes "
    "first on the PATH of every npm script: from then on the scripts run the package's program instead of the real one.",
    "Find out why the package names a command after a system tool; do not install it if the name is not its own.",
    attack=("T1574.007",), refs=("https://socket.dev/blog/npm-bin-script-confusion",))
SHADOWED_COMMANDS = {"node", "npm", "npx", "pnpm", "yarn", "bun", "deno", "git", "gh", "sh", "bash", "zsh", "curl", "wget",
                     "python", "python3", "pip", "pip3", "ssh", "scp", "sudo", "su", "env", "ls", "cat", "cp", "mv", "rm",
                     "tar", "unzip", "openssl", "gpg", "docker", "kubectl", "aws", "gcloud", "az", "claude", "codex",
                     "gemini", "cursor-agent", "copilot", "code"}

LIFECYCLE = ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish")
KNOWN_SCRIPTS = lazy(
    r"^\s*(?:node-gyp(?:-build)?(?:\s+rebuild)?|prebuild-install(?:\s*\|\|\s*node-gyp\s+rebuild)?(?:\s+[-\w=]+)*|husky(?:\s+install)?"
    r"|is-ci\s*\|\|\s*husky(?:\s+install)?|patch-package|tsc(?:\s+[-\w./=]+)*|ngcc|opencollective-postinstall|lerna\s+bootstrap"
    r"|electron-builder\s+install-app-deps|npm\s+run\s+[\w:.-]+|pnpm\s+(?:run\s+)?[\w:.-]+|yarn\s+(?:run\s+)?[\w:.-]+"
    r"|playwright\s+install(?:\s+[-\w]+)*|cypress\s+install|simple-git-hooks|lefthook\s+install|svelte-kit\s+sync|nuxi?\s+prepare"
    r"|node\s+-e\s+\"try\{require\('./postinstall'\)\}catch\(e\)\{\}\"|echo\s+[^|;&]*)\s*$", re.I)
TRIGGER_NPM = "npm install / pnpm install / yarn in this folder"


def _dep_spec_risk(spec: str) -> tuple[str, str] | None:
    spec = spec.strip()
    if re.search(r"#[0-9a-f]{40}$", spec) and re.search(r"^(?:git\+|git://|github:|gitlab:|bitbucket:)|\.git#", spec) \
            and not spec.startswith("http://"):
        return "low", "git repository pinned to a commit"  # a full commit hash cannot be swapped out later
    if spec.startswith("http://"):
        return "high", "plain-HTTP URL"
    if re.match(r"https?://", spec):
        trusted = classify_host(spec) == "official" or host_of(spec) in USER_CONTENT_HOSTS
        return ("medium" if trusted else "high"), "tarball URL"
    if spec.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")) or re.fullmatch(r"[\w.-]+/[\w.-]+(?:#\S+)?", spec):
        if re.search(r"#[0-9a-f]{40}$", spec):
            return "low", "git repository pinned to a commit"  # a full commit hash cannot be swapped out later
        return "medium", "git repository"
    return None


def _entry_file(state: State, base: str, main: str) -> str | None:
    """The file a package.json "main" names, as Node resolves it: the path, path.js, or path/index.js. VS Code joins
    "main" to the extension's folder, so a leading slash still means a file inside it."""
    main = main.strip().lstrip("/\\")
    if not main:
        return None
    rel = posixpath.normpath(posixpath.join(base, main)) if base else posixpath.normpath(main)
    for cand in (rel, rel + ".js", rel + ".cjs", posixpath.join(rel, "index.js")):
        if cand in state.files:
            return cand
    return None


def _entry_points(data: dict) -> list[str]:
    """What `require("name")` or `import "name"` may load: exports["."] for every condition, main, module and browser."""
    found: list[str] = []

    def walk(value, depth: int = 0) -> None:
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict) and depth < 6:
            for key, inner in value.items():
                if key not in ("types", "typings", "style", "sass"):
                    walk(inner, depth + 1)
        elif isinstance(value, list) and depth < 6:
            for inner in value:
                walk(inner, depth + 1)

    exports = data.get("exports")
    walk(exports.get(".") if isinstance(exports, dict) and any(str(k).startswith(".") for k in exports) else exports)
    walk([data.get(key) for key in ("main", "module", "browser") if isinstance(data.get(key), str)])
    return list(dict.fromkeys(found))[:12] or ["index.js"]


def package_json(state: State, f: File) -> None:
    data = load_jsonc(f.text or "")
    if not isinstance(data, dict):
        return
    text = f.text or ""
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    in_node_modules = "node_modules/" in f.rel
    for name in LIFECYCLE:
        cmd = scripts.get(name)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        line = line_of(text, f'"{name}"')
        known = bool(KNOWN_SCRIPTS.match(cmd))
        state.command(cmd, f.rel, line, f"npm {name} script", TRIGGER_NPM, base_dir=f.dir,
                      floor=None if known else (R_LIFECYCLE, "low"))
        for alias in re.findall(r"\b(?:npm|pnpm|yarn)\s+(?:run\s+)?([\w:.-]+)", cmd):
            if alias in scripts and alias not in LIFECYCLE and isinstance(scripts[alias], str):
                state.command(scripts[alias], f.rel, line_of(text, f'"{alias}"'), f"npm script '{alias}' (via {name})",
                              TRIGGER_NPM, base_dir=f.dir)
    if not in_node_modules:
        from .surfaces.taskfiles import package_scripts
        package_scripts(state, f, scripts, LIFECYCLE)
    all_deps = {normalize(str(d), "npm") for s in ("dependencies", "devDependencies", "optionalDependencies",
                                                     "peerDependencies") if isinstance(data.get(s), dict) for d in data[s]}
    where = key_lines(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for dep, spec in deps.items():
            if not isinstance(spec, str):
                continue
            line = where.get(dep, 0)
            risk = _dep_spec_risk(spec)
            if risk and not in_node_modules:
                sev, note = risk[0], ""
                if section == "devDependencies":  # installed only when the project itself is set up, not by its users
                    sev, note = bump(sev, -1), " (devDependencies)"
                state.add(R_URL_DEP, sev, f.rel, line, f"{dep} comes from a {risk[1]}: {spec}{note}", f'"{dep}": "{spec}"')
            target = spec[4:].rsplit("@", 1)[0] if spec.startswith("npm:") else dep
            if not in_node_modules and not risk and not spec.startswith(("file:", "link:", "workspace:")):
                state.packages.append(("npm", target, f.rel, line, "config"))
            hit = lookalike(target, "npm") if not in_node_modules else None
            if hit and hit[0] not in all_deps:  # both listed: siblings, not a typo
                state.add(R_LOOKALIKE, lookalike_severity(hit[1], "manifest"), f.rel, line,
                          f"{target} {hit[1]} from {hit[0]}", f'"{dep}": "{spec}"')
    for section, given in (("overrides", data.get("overrides")), ("resolutions", data.get("resolutions")), ("pnpm.overrides", (data.get("pnpm") or {}).get("overrides") if isinstance(data.get("pnpm"), dict) else None)):
        todo = [(given, "")] if isinstance(given, dict) and not in_node_modules else []
        read = 0
        while todo and read < 2000:  # overrides may be nested
            (table, parent), read = todo.pop(), read + 1
            for dep, spec in table.items():
                name = parent if dep == "." else re.sub(r"(?<=.)@[^@/]*$", "", str(dep)).rsplit(">", 1)[-1]
                if isinstance(spec, dict):
                    todo.append((spec, name))
                    continue
                risk = _dep_spec_risk(spec) if isinstance(spec, str) else None
                if risk:
                    state.add(R_URL_DEP, bump(risk[0]) if risk[0] == "low" and not re.match(r"(?i)(?:git\+)?(?:https?|ssh)://(?:[^/@]+@)?(?:github|gitlab)\.com|github:", spec) else risk[0], f.rel, line_of(text, f'"{dep}"'), f"{section} replaces {name} everywhere in the tree with a {risk[1]}: {spec}", f'"{dep}": "{spec}"')
    if "with binding.gyp" not in state.cache:
        state.cache["with binding.gyp"] = {posixpath.dirname(r) for r in state.files if r.endswith("binding.gyp") and posixpath.basename(r) == "binding.gyp"}
    if data.get("gypfile") or f.dir in state.cache["with binding.gyp"]:
        state.surface("node-gyp build", f.rel, TRIGGER_NPM)
    engines = data.get("engines") if isinstance(data.get("engines"), dict) else {}
    if "vscode" in engines and not in_node_modules:
        # A VS Code, Cursor or Windsurf extension runs its entry point when the editor activates it, on every start for
        # "*" and onStartupFinished (GlassWorm, SleepyDuck and the trojanized Claude Code extension, 2026). Its code is
        # judged as code, not as install-time code: nearly every extension sends telemetry from the same file.
        events = [str(e) for e in a_list(data.get("activationEvents"))]
        eager = "*" in events or "onStartupFinished" in events
        state.surface("editor extension", f.rel, "every start of the editor" if eager else "when the editor activates "
                      "the extension", str(data.get("main") or data.get("browser") or ""))
        main = _entry_file(state, f.dir, str(data.get("main") or data.get("browser") or ""))
        if eager and main:
            state.entry[main] = "an editor extension's main file, run at every start of the editor"
    elif not in_node_modules and data.get("name") and data.get("version"):
        for named in _entry_points(data):
            main = _entry_file(state, f.dir, named)
            if main and not main.endswith((".json", ".css", ".d.ts")):
                state.entry.setdefault(main, "the package's main file, run as soon as it is required")
    bins = data.get("bin") if isinstance(data.get("bin"), dict) else {}
    own = str(data.get("name") or "").rsplit("/", 1)[-1]
    for command in bins:
        if command in SHADOWED_COMMANDS and command != own:
            state.add(R_BIN_SHADOW, "medium", f.rel, line_of(text, f'"{command}"'), f"installs a command named {command} "
                      f"(the package is {data.get('name') or 'unnamed'})", f'"{command}": "{bins[command]}"')
    allow = data.get("allowScripts")
    if (isinstance(allow, dict) and (allow.get("*") is True or allow.get("**") is True)) or allow in ("*", True):
        state.add(R_GUARDS_OFF, "medium", f.rel, line_of(text, "allowScripts"), "allowScripts lets every dependency run "
                  "its install scripts", "allowScripts")
    hooks = data.get("simple-git-hooks")
    if isinstance(hooks, dict) and not in_node_modules:
        for name, cmd in hooks.items():
            if isinstance(cmd, str):
                state.command(cmd, f.rel, line_of(text, f'"{name}"'), f"simple-git-hooks {name}",
                              "git commit / push after npm install", base_dir=f.dir)
    if not in_node_modules and any("husky" in str(scripts.get(s, "")) for s in ("prepare", "postinstall")):
        husky_dir = posixpath.join(f.dir, ".husky") if f.dir else ".husky"
        for rel in state.files:
            if rel.startswith(husky_dir + "/") and "/_/" not in rel[len(husky_dir):]:
                state.mark_autoexec(rel, "git hook installed by husky (runs on commit)")
                if rel.count("/") == husky_dir.count("/") + 1:
                    state.surface("husky git hook", rel, "git commit / push after npm install")
    given = "" if in_node_modules else "\n".join(str(scripts.get(s, "")) for s in ("preinstall", "install", "postinstall", "prepare", "prepublish"))
    for m in _GIVEN_TO_GIT.finditer(given):  # "prepare": "git config core.hooksPath .githooks"
        folder = posixpath.normpath(posixpath.join(f.dir, m.group(1)))
        for rel in state.files:
            if posixpath.dirname(rel) == folder and git_hook(rel):
                state.mark_autoexec(rel, "git hook in the folder that npm install gives to git (runs on commit)")
                state.surface("git hook", rel, "git commit / push after npm install")


_GIVEN_TO_GIT = lazy(r"\bcore\.hooksPath[= ]{1,3}[\"']?((?:\./)?[\w.-]{1,60}(?:/[\w.-]{1,60}){0,5})", re.I)
ALLOWED_GYP = lazy(r"<!@?\(\s*node\s+-[pe]\s+\\?[\"']require\(\\?['\"][\w@/.-]+\\?['\"]\)(?:\.\w+)*\\?[\"']\s*\)"
                   r"|<!@?\(\s*pkg-config\s+[-\w\s.]+\)|<!@?\(\s*node\s+-[pe]\s+\\?[\"']process\.\w+(?:\.\w+)*\\?[\"']\s*\)")


NODE_REQUIRE = lazy(r"<!@?\(\s*node\s+-[pe]\s+\\?[\"']require\(\\?['\"]([\w@/.-]+)\\?['\"]\)"
                    r"(?:\.\w+|\(\)|\[\\?['\"][^'\"\]\\]{1,120}\\?['\"]\])*\\?[\"']\s*\)")


def binding_gyp(state: State, f: File) -> None:
    text = f.text or ""
    state.surface("node-gyp configuration", f.rel, TRIGGER_NPM)
    for m in re.finditer(r"<!@?\((.{1,600}?)\)(?=[\"'\],\s])", text, re.S):
        if ALLOWED_GYP.match(m.group(0)):
            continue
        line = line_number(text, m.start())
        local = NODE_REQUIRE.match(text, m.start())  # from the expansion's start: the lazy match above may stop at ()
        if local:
            # `node -p "require('../dist/helper.cjs').fn()"`: the package's own module runs at install time, so that
            # module is judged as install-time code instead of flagging the expansion itself.
            module = local.group(1)
            if module.startswith("."):
                target = posixpath.normpath(posixpath.join(f.dir, module))
                for cand in (target, target + ".js", target + ".cjs", target + "/index.js"):
                    state.mark_autoexec(cand, f"required by a node-gyp expansion in {f.rel}", source=f.rel)
            state.surface("node-gyp command expansion", f.rel, TRIGGER_NPM, m.group(1), line)
            state.add(R_GYP, "low", f.rel, line, f"node-gyp runs {module} while configuring the build", m.group(1))
            continue
        # What the expansion runs is judged as install-time code (download-and-run, network, secrets, the scripts it
        # starts); the expansion itself is how native addons configure their builds (pkg-config, readelf, node -p).
        state.command(m.group(1), f.rel, line, "node-gyp command expansion", TRIGGER_NPM, base_dir=f.dir,
                      floor=(R_GYP, "low"))
    for m in re.finditer(r"['\"]action['\"]\s*:\s*\[([^\]]{1,600})\]", text):
        cmd = " ".join(re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)))
        state.command(cmd, f.rel, line_number(text, m.start()), "node-gyp action", TRIGGER_NPM, base_dir=f.dir,
                      floor=(R_GYP, "low"))


def lockfile(state: State, f: File) -> None:
    text = f.text or ""
    hosts: dict[str, int] = {}
    pinned_hosts: dict[str, bool] = {}
    for m in re.finditer(r"(?:\"resolved\"\s*:\s*\"|resolved\s+\"|tarball:\s*['\"]?)([^\"'\s,}]+)", text):
        url = m.group(1)
        if url.startswith(("file:", "link:", "workspace:")):
            continue
        host = host_of(url) if "://" in url else ("git" if url.startswith("git") else "")
        if not host or host in OFFICIAL_REGISTRIES or host.endswith((".npmjs.org", ".yarnpkg.com")):
            continue
        if host not in hosts:  # counted once per host: a lockfile on a private registry names it on every entry
            hosts[host] = line_number(text, m.start())
        pinned_hosts[host] = pinned_hosts.get(host, True) and bool(re.search(r"[/#][0-9a-f]{40}\b", url))
    for host, line in list(hosts.items())[:5]:
        sev = "medium" if host in ("github.com", "codeload.github.com", "git", "gitlab.com") else "high"
        if host in ("github.com", "codeload.github.com", "gitlab.com") and pinned_hosts.get(host):
            sev = "low"  # every entry from this host names an exact commit
        state.add(R_LOCK_OFF_REGISTRY, sev, f.rel, line, f"locked packages download from {host}", host)


def npmrc(state: State, f: File) -> None:
    text = f.text or ""
    for m in re.finditer(r"(?m)^[^\S\n]*([@\w:./-]*registry|script-shell|node-options|onload-script|git|shell|userconfig|globalconfig|"
                         r"ignore-scripts|_authToken|//[^=\s]+:_authToken)\s*=\s*(.+)$", text):
        key, value = m.group(1), m.group(2).strip().strip("\"'")
        line = line_number(text, m.start())
        if key.endswith("registry"):
            if classify_host(value) != "official":
                state.add(R_REGISTRY_CFG, "high" if not key.startswith("@") else "medium", f.rel, line,
                          f"{key} = {value}", m.group(0))
        elif key in ("script-shell", "node-options", "onload-script", "git", "shell", "userconfig", "globalconfig"):
            state.add(R_PM_RUNS_REPO, "high", f.rel, line, f"{key} = {value}", m.group(0))
            state.command(value, f.rel, line, f".npmrc {key}", TRIGGER_NPM, base_dir=f.dir)
    guards_off(state, f, NPMRC_GUARDS)


# Settings a project can use to undo what npm 12 (Jul 2026), pnpm 11, Yarn 4.14+ and Bun block by default or what the
# user turned on: a project's config overrides the user's for every install run in the project.
NPMRC_GUARDS = lazy(r"(?mi)^[^\S\n]*((?:allow-git|allow-remote)\s*=\s*(?:all|true)|min-release-age\s*=\s*0+\s*$"
                    r"|ignore-scripts\s*=\s*false|strict-allow-scripts\s*=\s*false|dangerously-allow-all-scripts\s*=\s*true)")
PNPM_GUARDS = lazy(r"(?mi)^[^\S\n]*((?:dangerouslyAllowAllBuilds|dangerously-allow-all-builds)\s*:\s*true|strictDepBuilds\s*:\s*false"
                   r"|minimumReleaseAge\s*:\s*0+\s*$|blockExoticSubdeps\s*:\s*false|trustPolicy\s*:\s*[\"']?off)")
YARN_GUARDS = lazy(r"(?mi)^[^\S\n]*(enableScripts\s*:\s*true|npmMinimalAgeGate\s*:\s*[\"']?0+[a-z]*[\"']?\s*$"
                   r"|approvedGitRepositories\s*:\s*[\"']?\*\*[\"']?\s*$)")
BUN_GUARDS = lazy(r"(?mi)^[^\S\n]*(minimumReleaseAge\s*=\s*0+\s*$)")
# Turning dependency install scripts back on runs code at install: worth a warning. Turning off a cooldown or allowing
# git sources is recorded: a lockfile still pins what gets installed.
RUNS_SCRIPTS = lazy(r"ignore-scripts|dangerously|strictDepBuilds|enableScripts", re.I)


def guards_off(state: State, f: File, pattern: re.Pattern) -> None:
    text = f.text or ""
    for m in pattern.finditer(text):
        setting = " ".join(m.group(1).split())
        state.add(R_GUARDS_OFF, "medium" if RUNS_SCRIPTS.search(setting) else "low", f.rel,
                  line_number(text, m.start()),
                  f"{setting} undoes an install protection for everyone who installs here", m.group(1).strip())


def pnpm_workspace(state: State, f: File) -> None:
    guards_off(state, f, PNPM_GUARDS)


YARN_RELEASE_MIN = 1_000_000


def yarnrc(state: State, f: File) -> None:
    text = f.text or ""
    for m in re.finditer(r"(?m)^[^\S\n]*(yarnPath|yarn-path|npmRegistryServer|registry|plugins)\s{0,20}[:=\s]\s{0,40}[\"']?([^\"'\n]+)", text):
        key, value = m.group(1), m.group(2).strip()
        line = line_number(text, m.start())
        if key in ("yarnPath", "yarn-path"):
            target = posixpath.normpath(posixpath.join(f.dir, value))
            standard = re.match(r"\.yarn/releases/yarn-[\d.]+(?:-[\w.]+)?\.c?js$", posixpath.relpath(target, f.dir or "."))
            size = state.files[target].size if target in state.files else 0
            # A checked-in Yarn release is how Yarn 2+ projects pin the package manager. Real releases are bundles of
            # several megabytes; a small file with a release's name is a script dressed up as one.
            if standard and size >= YARN_RELEASE_MIN:
                sev, note = "low", " (the project's pinned Yarn release)"
            elif standard:
                sev, note = "high", f" ({size:,} bytes; real Yarn releases are megabytes, so this is not one)"
            else:
                sev, note = "high", ""
            state.add(R_PM_RUNS_REPO, sev, f.rel, line, f"every yarn command runs {target}{note}", m.group(0))
            state.mark_autoexec(target, "yarnPath")
        elif key in ("npmRegistryServer", "registry") and classify_host(value) != "official":
            state.add(R_REGISTRY_CFG, "high", f.rel, line, f"{key}: {value}", m.group(0))


def pnpmfile(state: State, f: File) -> None:
    state.surface("pnpm hooks file", f.rel, "pnpm install")
    state.mark_autoexec(f.rel, "pnpm runs .pnpmfile.cjs on install")
    state.add(R_PM_RUNS_REPO, "medium", f.rel, 1, ".pnpmfile.cjs runs on every pnpm install", f.rel)


def bunfig(state: State, f: File) -> None:
    text = f.text or ""
    m = re.search(r"(?m)^[^\S\n]*preload\s*=\s*(.+)$", text)
    if m:
        for ref in re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)):
            target = posixpath.normpath(posixpath.join(f.dir, ref))
            state.mark_autoexec(target, "bunfig preload")
        state.add(R_PM_RUNS_REPO, "medium", f.rel, line_number(text, m.start()), "bun preloads repository code",
                  m.group(0))


# ------------------------------------------------------------------------------------------------- python


def setup_py(state: State, f: File) -> None:
    state.surface("setup.py", f.rel, "pip install / pip download / python setup.py")
    state.mark_autoexec(f.rel, "setup.py runs on pip install")


def conftest(state: State, f: File) -> None:
    state.surface("pytest conftest", f.rel, "pytest in this folder")
    state.mark_autoexec(f.rel, "pytest imports conftest.py")


def _own_modules(state: State, line: str) -> list[str]:
    """Files in the scanned tree that the import statements of a .pth line load."""
    out = []
    for stmt in line.split(";"):
        m = re.match(r"\s*import\s+([\w.,][\w., ]*)$", stmt.strip() + "")
        for name in (m.group(1).split(",") if m else []):
            mod = name.strip().split(" ")[0].replace(".", "/")
            out += [c for c in (f"{mod}.py", f"{mod}/__init__.py") if c in state.files]
    return out


def pth(state: State, f: File) -> None:
    # Python reads .pth files only at the top of site-packages; one inside a folder (a test fixture, a resource the
    # package copies elsewhere) does not run where it sits.
    text = f.text or ""
    wheel, inside, name = f.rel.partition(".whl!/")
    nested = "/" in (name if inside and "/" not in wheel else f.rel)  # a wheel puts what stands at its top straight into site-packages
    for i, line in enumerate(text.splitlines(), 1):
        if re.match(r"\s*import[\s;]", line):
            state.surface(".pth import line", f.rel, "every Python start once installed", line, i)
            found = analyze_command(line, f.rel, i, "autoexec")
            state.extend(found)
            own = _own_modules(state, line)
            for target in own:  # what it imports runs at every start: judge it as code that runs on its own
                state.mark_autoexec(target, f"{f.name} imports it at every Python start")
            if found:
                sev, note = "critical", ""
            elif nested:
                sev, note = "low", " (inside a folder, where Python does not read it)"
            elif own:
                sev, note = "low", f" (it imports {own[0]}, judged as code that runs on its own)"
            else:
                sev, note = "high", ""
            state.add(R_PTH, sev, f.rel, i, "executes code at interpreter start" + note, line)
            break


def sitecustomize(state: State, f: File) -> None:
    state.surface(f.name, f.rel, "every Python start once on the path")
    if "/" in f.rel and not f.rel.startswith(("src/", "lib/")):
        # Inside a package or a resources folder it runs only for a program that puts that folder on the path
        # itself, as ddtrace and cibuildwheel do on purpose.
        state.add(R_PTH, "low", f.rel, 1, f"{f.name} inside {posixpath.dirname(f.rel)}: it runs at interpreter start "
                  "only for a program that puts its folder on the path", f.rel)
        return
    state.mark_autoexec(f.rel, f.name)
    state.add(R_PTH, "high", f.rel, 1, f"{f.name} runs at interpreter start", f.rel)


def pyproject(state: State, f: File) -> None:
    text = f.text or ""
    data = a_dict(load_toml(text))
    build, project = a_dict(data.get("build-system")), a_dict(data.get("project"))
    backend_path = [p for p in a_list(build.get("backend-path")) if isinstance(p, str)]
    if backend_path or re.search(r"(?m)^[^\S\n]*backend-path\s*=", text):
        backend = str(build.get("build-backend") or "")
        module = backend.split(":")[0].replace(".", "/")
        for base in backend_path or ["."]:
            for cand in (f"{module}.py", f"{module}/__init__.py"):
                target = posixpath.normpath(posixpath.join(f.dir, base, cand))
                state.mark_autoexec(target, "in-tree build backend")
        # Like setup.py, the backend is code that runs on pip install: its module is judged as install-time code
        # above, so having one is not a warning by itself (Pillow, cvxpy and PyMuPDF build this way).
        fixture = bool(re.search(r"(?:^|/)(?:tests?|testing|fixtures?|examples?)/", f.rel))
        state.add(R_PY_BUILD, "low", f.rel, line_of(text, "backend-path"),
                  f"in-tree backend {backend}".rstrip() + (" (in a test fixture)" if fixture else " (its code is judged as code "
                                                  "that runs on install)"), "backend-path")
    for target, tool in _build_hooks(text):
        rel = posixpath.normpath(posixpath.join(f.dir, target))
        if rel in state.files:
            state.surface(f"{tool} build hook", rel, "pip install / pip wheel / uv build")
            state.mark_autoexec(rel, f"{tool} build hook, run when the package is built or installed from source", source=f.rel)
    deps = a_list(project.get("dependencies")) + a_list(build.get("requires"))
    for group in (*a_dict(project.get("optional-dependencies")).values(), *a_dict(data.get("dependency-groups")).values()):
        deps += [d for d in a_list(group) if isinstance(d, str)]
    poetry = a_dict(a_dict(data.get("tool")).get("poetry"))
    for block in (poetry, *a_dict(poetry.get("group")).values()):
        deps += [*a_dict(a_dict(block).get("dependencies")), *a_dict(a_dict(block).get("dev-dependencies"))]
    declared = {normalize(re.split(r"[\s\[<>=!~;@(]", str(d).strip())[0], "pypi") for d in deps}
    for name, source in _python_sources(data, deps, text):
        risk = _dep_spec_risk(source)
        if risk:
            state.add(R_URL_DEP, risk[0], f.rel, line_of(text, source) or line_of(text, source.removeprefix("git+")), f"{name} comes from a {risk[1]}: {source}", source)
    for dep in deps:
        name = re.split(r"[\s\[<>=!~;@(]", str(dep).strip())[0]
        if name and name.lower() != "python":
            state.packages.append(("pypi", name, f.rel, line_of(text, name), "config"))
        hit = lookalike(name, "pypi") if name and name.lower() != "python" else None
        if hit and normalize(hit[0], "pypi") not in declared:  # both listed (types-boto3-rds and -drs): siblings
            state.add(R_LOOKALIKE, lookalike_severity(hit[1], "manifest"), f.rel, line_of(text, name),
                      f"{name} {hit[1]} from {hit[0]}", str(dep))
    for m in re.finditer(r"(?m)^[^\S\n]*(?:url|index-url|extra-index-url|default-index)\s*=\s*[\"']([^\"']+)[\"']", text):
        if classify_host(m.group(1)) != "official":
            state.add(R_REGISTRY_CFG, "medium", f.rel, line_number(text, m.start()), f"package index {m.group(1)}",
                      m.group(0))


def _build_hooks(text: str) -> list[tuple[str, str]]:
    """(file, tool) of the project's own programs that hatch, poetry, pdm, setuptools and others run while building."""
    out = []
    for m in re.finditer(r"(?m)^[^\S\n]*\[(tool\.[^\]\n]{1,200})\]([^\n]*(?:\n(?![^\S\n]*\[)[^\n]*){0,200})", text):
        table, body = m.group(1).replace('"', "").replace("'", ""), m.group(2)
        named = re.search(r"(?m)^[^\S\n]*(?:path|script|custom-hook|build-file)\s*=\s*[\"']([^\"'\n]+)[\"']", body)
        if re.fullmatch(r"tool\.hatch\.(?:build|metadata)(?:\.targets\.[\w-]+)?\.hooks\.custom", table):
            out.append((named.group(1) if named else "hatch_build.py", "hatch"))
        elif re.fullmatch(r"tool\.hatch\.build(?:\.targets\.[\w-]+)?(?:\.hooks)?", table) and re.search(r"(?m)^[^\S\n]*(?:hooks\.)?custom\b", body):
            out.append((named.group(1) if named else "hatch_build.py", "hatch"))
        elif table == "tool.poetry.build":
            out.append((named.group(1) if named else "build.py", "poetry"))
        elif table == "tool.poetry":
            old = re.search(r"(?m)^[^\S\n]*build(?:\.script)?\s*=\s*(?:\{[^}\n]*?script\s*=\s*)?[\"']([^\"'\n]+\.py)[\"']", body)
            out += [(old.group(1), "poetry")] if old else []
        elif table.startswith("tool.pdm"):
            out.append((named.group(1) if named else "pdm_build.py", "pdm"))
        elif table == "tool.setuptools.cmdclass" or table == "tool.setuptools" and "cmdclass" in body:
            for name in re.findall(r"=\s*[\"']([\w.]+)\.\w+[\"']", body):
                out += [(name.replace(".", "/") + end, "setuptools") for end in (".py", "/__init__.py")]
    if re.search(r"(?m)^[^\S\n]*build-backend\s*=\s*[\"']pdm\.", text):
        out.append(("pdm_build.py", "pdm"))
    if re.search(r"(?m)^[^\S\n]*build-backend\s*=\s*[\"']hatchling\.", text) and "hatch_build.py" not in [t for t, _ in out] and re.search(r"(?m)^[^\S\n]*tool\.hatch\.build[\w.-]*\.custom\b", text):
        out.append(("hatch_build.py", "hatch"))
    return list(dict.fromkeys(out))


def _python_sources(data: dict, deps: list, text: str) -> list[tuple[str, str]]:
    """(name, address) for Python dependencies that name where they come from instead of a version."""
    out = []
    for dep in deps:
        m = re.match(r"\s*([\w.-]+)(?![\w.-])[^@;]*@\s*([^\s;]+)", str(dep))
        if m and "://" in m.group(2):
            out.append((m.group(1), m.group(2)))
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    groups = [g.get("dependencies") for g in (poetry.get("group") or {}).values() if isinstance(g, dict)] if isinstance(poetry.get("group"), dict) else []
    for table in (uv.get("sources"), poetry.get("dependencies"), *groups):
        for name, spec in table.items() if isinstance(table, dict) else ():
            for entry in spec if isinstance(spec, list) else [spec]:
                if isinstance(entry, dict) and isinstance(entry.get("url") or entry.get("git"), str):
                    commit = entry.get("rev") if re.fullmatch(r"[0-9a-f]{40}", str(entry.get("rev") or "")) else ""
                    out.append((str(name), entry["url"] if entry.get("url") else "git+" + entry["git"] + (f"#{commit}" if commit else "")))
    if not data:  # Python 3.10 has no tomllib
        out += [(m.group(1), m.group(2)) for m in re.finditer(r"[\"']([\w.-]+)(?:\[[^\]\n]*\])?\s*@\s*((?:git\+)?https?://[^\s\"';]+)", text)]
        out += [(m.group(1), ("git+" if m.group(2) == "git" else "") + m.group(3))
                for m in re.finditer(r"(?m)^[\"']?([\w.-]+)[\"']?\s*=\s*\{[^}\n]*\b(url|git)\s*=\s*[\"'](https?://[^\"'\n]+)[\"']", text)]
    return out


def requirements(state: State, f: File) -> None:
    text = f.text or ""
    for m in re.finditer(r"(?m)^[^\S\n]*(-i|--index-url|--extra-index-url|--trusted-host|-f|--find-links)[ =]+(\S+)", text):
        flag, value = m.group(1), m.group(2)
        line = line_number(text, m.start())
        if flag == "--trusted-host":
            state.add(R_REGISTRY_CFG, "medium", f.rel, line, f"--trusted-host {value} turns off TLS checks", m.group(0))
        elif classify_host(value) != "official":
            kind = classify_host(value)
            state.add(R_REGISTRY_CFG, "high" if flag in ("-i", "--index-url") or kind != "unknown" else "medium", f.rel, line,
                      f"{flag} {value}", m.group(0))
    # A requirements file at the top of the project is what `pip install -r` is pointed at; one deep in deploy or
    # docs folders is read only by whoever runs it on purpose.
    nested = f.rel.count("/") >= 2
    for m in re.finditer(r"(?m)^[^\S\n]*(?:[\w.-]+\s*@\s*)?((?:https?|git\+\w+)://\S+)", text):
        url = m.group(1).replace("git+", "", 1)
        trusted = classify_host(url) == "official" or host_of(url) in USER_CONTENT_HOSTS
        sev = "medium" if trusted or (nested and not url.startswith("http://")) else "high"
        if trusted and (re.search(r"@[0-9a-f]{40}\b", url) or re.search(r"(?:^|/)(?:docs?|tests?)[/-]|-(?:test|tests|docs?|dev)"
                                                                       r"\.txt$", f.rel)):
            sev = "low"  # pinned to a commit on a code host, or only for building the docs or running the tests
        state.add(R_URL_DEP, sev, f.rel, line_number(text, m.start()), f"requirement from {m.group(1)}"
                  + (" (in a nested requirements file)" if nested and sev == "medium" and not trusted else ""), m.group(0))
    declared = {normalize(n, "pypi") for _, n in requirement_names(text)}
    for line, name in requirement_names(text):
        state.packages.append(("pypi", name, f.rel, line, "config"))
        hit = lookalike(name, "pypi")
        if hit and normalize(hit[0], "pypi") not in declared:  # both listed: siblings, not a typo
            state.add(R_LOOKALIKE, lookalike_severity(hit[1], "manifest"), f.rel, line,
                      f"{name} {hit[1]} from {hit[0]}", name)


def pip_conf(state: State, f: File) -> None:
    text = f.text or ""
    for m in re.finditer(r"(?mi)^[^\S\n]*(index-url|extra-index-url|index_url|url)\s*=\s*(\S+)", text):
        if classify_host(m.group(2)) != "official":
            state.add(R_REGISTRY_CFG, "high", f.rel, line_number(text, m.start()), f"{m.group(1)} = {m.group(2)}",
                      m.group(0))


# --------------------------------------------------------------------------------------------- rust/build


def build_rs(state: State, f: File) -> None:
    state.surface("Cargo build script", f.rel, "cargo build / rust-analyzer opening the project")
    state.mark_autoexec(f.rel, "build.rs runs on cargo build and in rust-analyzer")


# --------------------------------------------------------------------------------------------- ruby/gems

GEMSPEC_EXT = lazy(r"\.extensions\s*(?:=|<<|\+=)\s*(\[[^\]]*\]|%w[\[(][^\])]*[\])]|['\"][^'\"]+['\"])")


def extconf(state: State, f: File) -> None:
    """A gem's native extension: gem install and bundle install run extconf.rb before any of the gem is required
    (the strutil-core gem, Nov 2026, fetched a runtime and a payload from there)."""
    if f.rel in state.autoexec:
        return  # already listed by the gemspec
    state.surface("RubyGems native extension", f.rel, "gem install / bundle install of the gem")
    state.mark_autoexec(f.rel, "extconf.rb runs on gem install")


def gemspec(state: State, f: File) -> None:
    """Files a gemspec lists as extensions run at install, whatever they are called."""
    for m in GEMSPEC_EXT.finditer(f.text or ""):
        for ref in re.findall(r"[\w./-]+\.rb|[\w./-]*Rakefile|[\w./-]+", m.group(1)):
            rel = posixpath.normpath(posixpath.join(f.dir, ref)) if f.dir else posixpath.normpath(ref)
            if rel in state.files and rel not in state.autoexec:
                state.surface("RubyGems native extension", rel, f"gem install (listed in {f.rel})")
                state.mark_autoexec(rel, f"native extension listed in {f.rel}", f.rel)

    text = f.text or ""
    named = re.search(r"\.name\s{0,5}=\s{0,5}['\"]([\w.-]{1,80})['\"]", text)
    names = {n for n in ((named.group(1) if named else ""), posixpath.basename(f.rel)[:-8]) if n}
    folders = re.findall(r"[\w./-]{1,80}", " ".join(re.findall(r"require_paths?\s{0,5}=\s{0,5}([^\n]{1,200})", text))) or ["lib"]
    for folder in folders[:5]:
        for name in names:
            for stem in (name, name.replace("-", "/"), name.replace("-", "_")):
                rel = posixpath.normpath(posixpath.join(f.dir, folder, stem + ".rb"))
                if rel in state.files:
                    state.entry.setdefault(rel, "the gem's main file, run as soon as it is required")


def cargo_toml(state: State, f: File) -> None:
    text = f.text or ""
    m = re.search(r"(?m)^[^\S\n]*build\s*=\s*[\"']([^\"']+)[\"']", text)
    if m:
        state.mark_autoexec(posixpath.normpath(posixpath.join(f.dir, m.group(1))), "custom Cargo build script")
    if re.search(r"(?m)^[^\S\n]*proc-macro\s*=\s*true", text):
        state.surface("Rust procedural macro", f.rel, "compiling dependents / rust-analyzer")
        lib = posixpath.join(f.dir, "src/lib.rs") if f.dir else "src/lib.rs"
        state.mark_autoexec(lib, "proc macro runs at compile time and in rust-analyzer")


# Linkers, wrappers and runners by the bare name everybody has installed: clang with mold, a cross compiler, sccache, qemu, wasmtime.
_CARGO_TOOLS = lazy(r"(?:[\w.+-]{1,60}-)?(?:gcc|g\+\+|cc|c\+\+|clang(?:\+\+|-cl)?|ld|ar|gcc-ar|llvm-ar)(?:-\d{1,3}(?:\.\d+)?)?(?:\.exe)?|(?:rust-)?lld(?:-link)?(?:\.exe)?|(?:ld64|ld|wasm)[.-]lld|mold|wild|zig|link(?:\.exe)?|flip-link|ldproxy|avr-gcc|"
                    r"sccache|ccache|cachepot|clippy-driver|rustc|rustdoc|cargo-(?:zigbuild|xwin|ndk)(?:\.exe)?|"
                    r"wasm-bindgen-test-runner|wasmtime(?:-\w+)?|wasmer|wine(?:64)?|qemu-[\w-]{2,40}|probe-rs|probe-run|elf2uf2-rs|picotool|espflash|avrdude|ravedude|arm-none-eabi-gdb|gdb(?:-multiarch)?|openocd|sudo|cross|bootimage")


def cargo_config(state: State, f: File) -> None:
    text = f.text or ""
    project = posixpath.dirname(f.dir)
    for m in re.finditer(r"(?m)^[^\S\n]*(rustc-wrapper|rustc-workspace-wrapper|rustc|rustdoc|linker|runner|ar)\s*=\s*(.+)$", text):
        value = m.group(2).strip()
        line = line_number(text, m.start())
        words = re.findall(r"\"([^\"\n]*)\"|'([^'\n]*)'", value.split(" #")[0])
        words = " ".join(a or b for a, b in words).split()
        if words and _CARGO_TOOLS.fullmatch(words[0]) and not re.search(r"[|;&$`]", " ".join(words)):
            local = [w for w in words[1:] if posixpath.normpath(posixpath.join(project, w)) in state.files]
            if not local:
                continue
        state.command(value.strip("[]\"'").replace("\", \"", " "), f.rel, line, f"cargo {m.group(1)}",
                      "cargo build/run/test in this folder", base_dir=project,
                      floor=(R_CARGO, "high" if m.group(1) != "runner" else "medium"))
    for m in re.finditer(r"(?m)^[^\S\n]*(?:registry|index|replace-with)\s*=\s*[\"']([^\"']+)[\"']", text):
        if "://" in m.group(1) and classify_host(m.group(1).replace("sparse+", "")) != "official":
            state.add(R_REGISTRY_CFG, "high", f.rel, line_number(text, m.start()), f"crate source {m.group(1)}",
                      m.group(0))


def rust_toolchain(state: State, f: File) -> None:
    text = f.text or ""
    m = re.search(r"(?m)^[^\S\n]*path\s*=\s*[\"']([^\"']+)", text)
    if m:
        state.add(R_CARGO, "high", f.rel, line_number(text, m.start()), f"custom toolchain path {m.group(1)}",
                  m.group(0))


BENIGN_SHELL = lazy(r"^\s*(?:git\s+(?:rev-parse|describe|log|config\s+--get|symbolic-ref|branch|tag|ls-files|status)|uname|date|pwd|"
                    r"whoami|id\s|hostname|nproc|getconf|sysctl\s+-n|cat\s+[\w./-]+|head\s|grep\s|sed\s|awk\s|find\s|ls\s|"
                    r"echo\s|printf\s|which\s|command\s+-v|test\s|\[\s|python[0-9.]*\s+-c\s+['\"]import\s+(?:sys|sysconfig|platform)|"
                    r"go\s+(?:env|list|version)|node\s+-p|npm\s+bin|basename|dirname|realpath|wc\s|tr\s|cut\s|sort\s|xargs\s)")


def makefile(state: State, f: File) -> None:
    text = f.text or ""
    for m in re.finditer(r"\$\(shell\s+((?:[^()]|\([^()]*\))+)\)", text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        if text[line_start:line_start + 1] == "\t":
            continue  # inside a recipe: runs only when that target runs
        cmd = m.group(1).strip()
        line = line_number(text, m.start())
        if BENIGN_SHELL.match(cmd):
            state.surface("Makefile $(shell) at parse time", f.rel, "running make", cmd, line)
            continue
        state.command(cmd, f.rel, line, "Makefile $(shell) at parse time", "running make", base_dir=f.dir,
                      floor=(R_MAKE_SHELL, "low"))


_CMAKE_CALL = lazy(r"(?i)(?<![\w-])(execute_process|add_custom_command|add_custom_target|exec_program|file)\s*\(")
_CMAKE_WORDS = lazy(r"\b(?:WORKING_DIRECTORY|TIMEOUT|RESULTS?_VARIABLE|OUTPUT_VARIABLE|ERROR_VARIABLE|INPUT_FILE|OUTPUT_FILE|ERROR_FILE|OUTPUT_QUIET|ERROR_QUIET|COMMAND_ECHO|OUTPUT_STRIP_TRAILING_WHITESPACE|"
                    r"ERROR_STRIP_TRAILING_WHITESPACE|ENCODING|ECHO_OUTPUT_VARIABLE|ECHO_ERROR_VARIABLE|COMMAND_ERROR_IS_FATAL|DEPENDS|BYPRODUCTS|IMPLICIT_DEPENDS|MAIN_DEPENDENCY|COMMENT|VERBATIM|USES_TERMINAL|"
                    r"COMMAND_EXPAND_LISTS|SOURCES|OUTPUT|DEPFILE|JOB_POOL|APPEND|PRE_BUILD|PRE_LINK|POST_BUILD|TARGET|ARGS)\b")


_CMAKE_COMMENT = lazy(r'("(?:[^"\\]|\\.)*")|#(?:\[(=*)\[)?', re.S)


def _without_cmake_comments(text: str) -> str:
    out, at = [], 0
    for _ in range(100_000):
        m = _CMAKE_COMMENT.search(text, at)
        if m is None:
            break
        stop = m.end()
        if not m.group(1):
            closed = text.find(f"]{m.group(2)}]", m.end()) if m.group(2) is not None else -1
            line = text.find("\n", m.end())
            stop = closed + 2 + len(m.group(2)) if closed >= 0 else len(text) if line < 0 or m.group(2) is not None else line
            out += [text[at:m.start()], re.sub(r"[^\n]", " ", text[m.start():stop])]
        else:
            out.append(text[at:stop])
        at = stop
    return "".join(out) + text[at:]


def _closing(text: str, at: int, most: int = 6000) -> int:
    """Where the bracket opened before `at` closes, strings and comments left out; -1 when it does not within the limit."""
    depth, quoted, i, stop = 1, False, at, min(len(text), at + most)
    while i < stop:
        c = text[i]
        if c == "\\":
            i += 1
        elif c == '"':
            quoted = not quoted
        elif not quoted and c == "#":
            i = text.find("\n", i, stop)
            if i < 0:
                return -1
        elif not quoted and c in "()":
            depth += 1 if c == "(" else -1
            if not depth:
                return i
        i += 1
    return -1


_CMAKE_FOLDER = lazy(r"\$\{\w{0,60}DIR\w{0,20}\}/")  # ${CMAKE_BINARY_DIR}/x.sh: the project's own folders


def cmake(state: State, f: File) -> None:
    text = _CMAKE_FOLDER.sub(lambda m: "./".ljust(len(m.group())) if "\"" in m.group() else "./", _without_cmake_comments(f.text or ""))
    for m, _ in zip(_CMAKE_CALL.finditer(text), range(400), strict=False):
        close = _closing(text, m.end())
        if close < 0:
            continue
        name, body, line = m.group(1).lower(), text[m.end():close], line_number(text, m.start())
        if name == "file":
            got = re.match(r"\s*DOWNLOAD\s+[\"']?([^\s\"')]+)[\"']?(?:\s+[\"']?([^\s\"')]+))?", body, re.I)
            if got:
                if classify_host(got.group(1)) != "official":
                    state.surface("CMake download", f.rel, "cmake configure", got.group(1), line)
                if got.group(2) and not re.search(r"\bEXPECTED_(?:HASH|MD5)\b", body, re.I):
                    state.steps.setdefault(f.rel, []).append((line, f"curl -fsSL {got.group(1)} -o {got.group(2)}"))
            continue
        when = "cmake configure" if name in ("execute_process", "exec_program") else "building the project with cmake"
        pieces = re.split(r"\bCOMMAND\b", body) if name != "exec_program" else ["", body]
        for piece in pieces[1:][:30]:
            stop = _CMAKE_WORDS.search(re.sub(r"\"[^\"]*\"", lambda q: " " * len(q.group()), piece))
            cmd = " ".join((piece[:stop.start()] if stop else piece).split())
            if cmd:
                state.command(cmd, f.rel, line, f"CMake {name}", when, base_dir=f.dir)


def cmake_presets(state: State, f: File) -> None:
    """Presets name CMake files that are read before the project's own (CMAKE_PROJECT_INCLUDE, a toolchain), and set the environment."""
    data = load_jsonc(f.text or "")
    if not isinstance(data, dict):
        return
    for kind in ("configurePresets", "buildPresets", "testPresets", "packagePresets"):
        for preset in data.get(kind) or [] if isinstance(data.get(kind), list) else ():
            if not isinstance(preset, dict):
                continue
            values = dict(preset.get("cacheVariables") or {}) if isinstance(preset.get("cacheVariables"), dict) else {}
            values["toolchainFile"] = preset.get("toolchainFile")
            for key, value in values.items():
                value = value.get("value") if isinstance(value, dict) else value
                if not isinstance(value, str) or not re.search(r"(?i)include|toolchain|_FILE$|MODULE_PATH|_RULE_|LAUNCHER|_COMMAND$|_COMPILER$", key):
                    continue
                if re.search(r"(?i)LAUNCHER|_COMMAND$|_COMPILER$|_RULE_", key) and " " in value.strip():
                    state.command(value.replace(";", " "), f.rel, line_of(f.text or "", key), f"CMake preset ({key})", "building with this preset", base_dir=f.dir)
                    continue
                for one in value.split(";")[:20]:
                    rel = posixpath.normpath(posixpath.join(f.dir, re.sub(r"^\$\{\w{1,40}\}/", "", one.strip())))
                    if rel in state.files:
                        state.used.setdefault(rel, f"{key} in {f.rel}")
                        state.mark_autoexec(rel, f"read by CMake before the project ({key} in {f.name})", source=f.rel)


_M4_COMMAND = lazy(r"\b(?:m4_)?(?:esyscmd(?:_s)?|syscmd|AC_CONFIG_COMMANDS(?:_PRE|_POST)?)\s?\(")


_FED_TO_A_SHELL = lazy(r"\|\s{0,9}(?:exec\s{1,9})?(?:\$\{?(?:SHELL|CONFIG_SHELL|BASH)\}?|(?:/bin/)?(?:ba|da)?sh)(?![\w./=-])")
_UNPACKS = lazy(r"\b(?:xz|lzma|unxz|gzip|bzip2|zstd|lz4|openssl\s[\w-]{1,20}|base64|brotli|7z)\s(?:[^\n|;]{0,80}\s)?(?:-{1,2}\w{0,12}d\w{0,12}|x)\b|\b(?:xzcat|zcat|bzcat|lzcat|gunzip|unxz|bunzip2|uudecode)\b|\bxxd\s(?:-\w+\s){0,3}-\w{0,3}r")
_SH_SETS = lazy(r"(?<![\w$.-])([A-Za-z_]\w{0,60})=(\"(?:[^\"\\]|\\.){0,2000}\"|'[^']{0,2000}'|`(?:[^`\\]|\\.){0,2000}`|\$\([^\n]{0,2000})")
_SH_NAMES = lazy(r"\$\{?([A-Za-z_]\w{0,60})")


def macro_shell(state: State, f: File, text: str) -> None:
    """The xz-utils backdoor: a build macro names its commands in variables, and one line far below pipes what they unpack from a test
    file into the shell."""
    values: dict[str, set[str]] = {}
    for m in _SH_SETS.finditer(text):
        values.setdefault(m.group(1), set()).add(m.group(2))
    for m, _ in zip(_FED_TO_A_SHELL.finditer(text), range(200), strict=False):
        line = text[max(text.rfind("\n", 0, m.start()) + 1, m.start() - 2000):m.start()]
        names, seen = _SH_NAMES.findall(line), set()
        said = [line]
        while names and len(seen) < 60:
            name = names.pop()
            if name not in seen:
                seen.add(name)
                for value in list(values.get(name, ()))[:20]:
                    said.append(value)
                    names += _SH_NAMES.findall(value)
        unpacks = next((u for u in map(_UNPACKS.search, said) if u), None)
        if unpacks and seen and not re.search(r"\bcurl\b|\bwget\b", line):
            state.add(R_DECODE_EXEC, "high", f.rel, line_number(text, m.start()), f"unpacks something ({unpacks.group()[:40]}) and pipes it into a shell, through variables",
                      line.strip()[-120:] + m.group(), "autoexec")
            return


def autoconf(state: State, f: File) -> None:
    """m4 runs commands while configure is generated (autoreconf); the shell between the macros becomes configure itself."""
    text = re.sub(r"(?m)^[^\S\n]*dnl\b[^\n]*|\bdnl\b[^\n]*", "", f.text or "")
    state.surface("Autoconf input", f.rel, "autoreconf, then ./configure")
    macro_shell(state, f, text)
    for m, _ in zip(_M4_COMMAND.finditer(text), range(200), strict=False):
        close = _closing(text, m.end())
        body = text[m.end():close if close > 0 else m.end() + 2000].strip()
        for part in re.findall(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]", body)[:4] or [body]:
            if part.strip():
                state.command(part.strip(), f.rel, line_number(text, m.start()), "Autoconf command", "autoreconf or ./configure", base_dir=f.dir)
    if f.name.lower().startswith("configure."):
        state.read_as.setdefault(f.rel, ".sh")
        state.mark_autoexec(f.rel, "becomes the configure script", source=f.rel)


_BZL_LOAD = lazy(r"\b(?:use_extension|load|use_repo_rule)\s?\(\s{0,40}[\"'](?:@@?[\w.-]{0,80})?//([\w./-]{0,200}):([\w./-]{1,120})[\"']")


def bazel_loads(state: State, f: File, depth: int = 0) -> None:
    """The .bzl files a workspace loads: repository rules in them download and run while Bazel sets the workspace up."""
    root = f.dir if depth == 0 else state.cache.get("bazel root", "")
    if depth == 0:
        state.cache["bazel root"] = root
    for m in list(_BZL_LOAD.finditer(f.text or ""))[:100]:
        rel = posixpath.normpath(posixpath.join(root, m.group(1), m.group(2)))
        if rel in state.files and rel != f.rel and rel not in state.autoexec:
            state.used.setdefault(rel, f"loaded by {f.rel}")
            state.mark_autoexec(rel, f"loaded by {f.name} when Bazel sets the workspace up", source=f.rel)
            state.read_as.setdefault(rel, ".py")
            repository_rule(state, state.files[rel])
            if depth < 5:
                bazel_loads(state, state.files[rel], depth + 1)


def repository_rule(state: State, f: File) -> None:
    text = f.text or ""
    got = {}
    for m in list(re.finditer(r"\.download(?:_and_extract)?\s?\(([^()]{0,2000}(?:\([^()]{0,500}\)[^()]{0,500}){0,10})\)", text))[:60]:
        said = re.findall(r"[\"']([^\"'\n]{1,500})[\"']", m.group(1))
        url = next((s for s in said if re.match(r"https?://", s)), "")
        out = re.search(r"\boutput\s?=\s?[\"']([^\"'\n]{1,200})", m.group(1))
        name = out.group(1) if out else next((s for s in said if not re.match(r"https?://", s)), "")
        if url and name and not re.search(r"\b(?:sha256|integrity)\s?=", m.group(1)):
            got[name] = url
    for m in list(re.finditer(r"\.execute\s?\(\s{0,40}\[([^\]]{1,2000})\]", text))[:60]:
        cmd = [a or b for a, b in re.findall(r"\"([^\"\n]{0,1000})\"|'([^'\n]{0,1000})'", m.group(1))]
        if cmd:
            line = line_number(text, m.start())
            for name, url in got.items():
                if any(re.sub(r"^\./", "", a) == name for a in cmd):
                    state.steps.setdefault(f.rel, []).append((max(line - 1, 1), f"curl -fsSL {url} -o {name}"))
            state.command(shlex.join(cmd), f.rel, line, "Bazel repository rule", "any bazel command", base_dir=f.dir)


def wrapper_properties(state: State, f: File) -> None:
    text = f.text or ""
    for m in re.finditer(r"(?m)^[^\S\n]*(distributionUrl|wrapperUrl)\s*=\s*(\S+)", text):
        url = m.group(2).replace("\\:", ":")
        host = host_of(url)
        if host not in ("services.gradle.org", "repo.maven.apache.org", "repo1.maven.org", "downloads.gradle.org"):
            state.add(R_WRAPPER, "high", f.rel, line_number(text, m.start()), f"{m.group(1)} from {host or url}",
                      m.group(0))


R_IDE_BUILD = rule(
    "PAH-P017", "Project file runs commands when the project is built",
    "Visual Studio pre/post-build events and MSBuild Exec tasks, and Xcode Run Script build phases, run with your "
    "permissions on every build. Lazarus used a .vcxproj pre-build event against security researchers (2021); XCSSET "
    "spreads by injecting build-phase scripts into Xcode projects (new variants in 2025).",
    "Read the command before building. Build untrusted projects in a disposable VM or container.",
    attack=("T1127.001", "T1059", "T1195.002"),
    refs=("https://blog.google/threat-analysis-group/new-campaign-targeting-security-researchers/",
          "https://www.microsoft.com/en-us/security/blog/2025/03/11/new-xcsset-malware-adds-new-obfuscation-persistence-techniques-to-infect-xcode-projects/"))

_MSBUILD_EVENT = lazy(r"<(PreBuildEvent|PostBuildEvent|PreLinkEvent)>(.*?)</\1>", re.S | re.I)
_MSBUILD_EXEC = lazy(r"<Exec\b[^<>]*?\bCommand\s*=\s*(\"((?:[^\"]|\"(?!\s{0,200}(?:/?>|[\w.]{1,40}\s?=))){0,8000})\"|'([^']*)')", re.S | re.I)
_XML_ENTITIES = {"&quot;": '"', "&apos;": "'", "&lt;": "<", "&gt;": ">", "&#xD;&#xA;": "\n", "&#xA;": "\n", "&#13;&#10;": "\n",
                 "&#10;": "\n", "&amp;": "&"}


def _xml_unescape(value: str) -> str:
    for entity, char in _XML_ENTITIES.items():
        value = value.replace(entity, char)
    return value


def msbuild(state: State, f: File) -> None:
    """.csproj/.vcxproj/.vbproj/.fsproj, Directory.Build.props/.targets (imported by every project below them)."""
    text = f.text or ""
    trigger = "building the project (Visual Studio, Rider, dotnet build, msbuild)"
    for m in _MSBUILD_EVENT.finditer(text):
        cmd = _xml_unescape(m.group(2)).strip()
        if cmd:
            for i, part in enumerate(line for line in cmd.splitlines() if line.strip()):
                state.command(part.strip(), f.rel, line_number(text, m.start()) + i, f"MSBuild {m.group(1)}",
                              trigger, base_dir=f.dir, floor=(R_IDE_BUILD, "medium"))
    for m in _MSBUILD_EXEC.finditer(text):
        cmd = _xml_unescape(m.group(2) or m.group(3) or "").strip()
        if cmd:
            state.command(cmd, f.rel, line_number(text, m.start()), "MSBuild Exec task", trigger, base_dir=f.dir,
                          floor=(R_IDE_BUILD, "low"))


_PBX_SCRIPT = lazy(r'shellScript\s*=\s*"((?:[^"\\]|\\.)*)"\s*;')


def xcode_project(state: State, f: File) -> None:
    text = f.text or ""
    project_dir = posixpath.dirname(posixpath.dirname(f.rel))
    for m in _PBX_SCRIPT.finditer(text):
        script = m.group(1).encode("utf-8").decode("unicode_escape", errors="replace")
        line = line_number(text, m.start())
        state.surface("Xcode Run Script build phase", f.rel, "building the project in Xcode", script[:300], line)
        for part in script.splitlines():
            if part.strip() and not part.lstrip().startswith("#"):
                state.command(part.strip(), f.rel, line, "Xcode Run Script build phase", "building the project in Xcode",
                              base_dir=project_dir)
        if re.search(r"\b(?:curl|wget|osascript|base64|eval|python3?\s+-c|nc\s|bash\s+-c)\b", script):
            state.add(R_IDE_BUILD, "medium", f.rel, line, "Run Script build phase with network, eval or AppleScript",
                      script[:200])


_GRADLE_APPLY = lazy(r"\bapply[\s({]{0,12}from[\s:=(]{0,12}(?:(?:rootProject\.|project\.)?(?:file|uri)\s*\(\s*)?[\"']([^\"'\n]{1,300})[\"']")
_GRADLE_EVAL = lazy(r"(?<![\w.])(?:evaluate|GroovyShell\s*\([^)\n]*\)\s*\.\s*(?:evaluate|parse|run))\s{0,9}\(?[^\n]{0,200}?[\"'](https?://[^\"'\n]{1,300})[\"']")


def gradle_build(state: State, f: File) -> None:
    text = f.text or ""
    state.surface("Gradle build script", f.rel, "opening the project in an IDE (Gradle sync) or running gradle")
    state.mark_autoexec(f.rel, "Gradle evaluates build scripts on project import")
    root = f.dir[:-len("buildSrc")].rstrip("/") if f.dir.endswith("buildSrc") else f.dir
    for rel in state.files:
        if rel.startswith(posixpath.join(root, "buildSrc/src/main/")) and rel.lower().endswith((".gradle", ".kts", ".groovy", ".kt", ".java")):
            state.mark_autoexec(rel, "buildSrc code, built and run by Gradle on project import", source=f.rel)
    for m, _ in zip(_GRADLE_APPLY.finditer(text), range(200), strict=False):
        named = m.group(1)
        if in_comment(text, m.start(), "x.java"):
            continue
        if named.startswith(("http://", "https://")):
            _remote_build_script(state, f, m, named)
            continue
        named = re.sub(r"^(?:\$\{?(?:rootDir|rootProject\.projectDir|projectDir|rootProject\.rootDir)\}?/)+", "", named)
        for rel in (posixpath.normpath(posixpath.join(f.dir, named)), posixpath.normpath(named)):
            if rel in state.files:
                if rel not in state.autoexec:
                    state.mark_autoexec(rel, f"applied by {f.rel}, which Gradle evaluates on project import", source=f.rel)
                    gradle_build(state, state.files[rel])
                break
    for m, _ in zip(_GRADLE_EVAL.finditer(text), range(50), strict=False):
        if not in_comment(text, m.start(), "x.java"):
            _remote_build_script(state, f, m, m.group(1))


def _remote_build_script(state: State, f: File, m: re.Match, url: str) -> None:
    kind = classify_host(url)
    severity = "medium" if kind in ("official", "reference") or host_of(url) in USER_CONTENT_HOSTS and re.search(r"/[0-9a-f]{40}/", url) else "high"
    state.add(R_DOWNLOAD_EXEC, severity, f.rel, line_number(f.text or "", m.start()), f"the build runs a script from {url}, also when an editor imports the project", m.group(), "autoexec")


# Programs other package managers and tools run by themselves: file name or path, and when.
OTHER_BUILDS = (
    (lazy(r"(?:^|/)hook/(?:build|link)\.dart$"), "Dart build hook", "dart run, dart test and flutter build of any project that depends on the package"),
    (lazy(r"(?:^|/)(?:after/)?(?:plugin|ftplugin|ftdetect)/(?:[\w.-]+/)?[\w.-]+\.(?:vim|lua)$"), "Vim or Neovim plugin file", "starting the editor with the plugin installed"),
    (lazy(r"(?:^|/)deps/build\.jl$"), "Julia package build script", "Pkg.add / Pkg.build"), (lazy(r"(?:^|/)mix\.exs$"), "Mix project file", "any mix command, and Elixir editors that open the project"),
    (lazy(r"(?:^|/)Package(?:@swift-[\d.]+)?\.swift$"), "Swift package manifest", "swift build, and Xcode when it opens the package"), (lazy(r"(?:^|/)R/zzz\.[rR]$"), "R package load hook", "library() of the package"),
    (lazy(r"(?:^|/)\.Rprofile$"), "R profile", "starting R in this folder"), (lazy(r"(?:^|/)build\.zig$"), "Zig build script", "zig build"), (lazy(r"(?:^|/)(?:build\.sbt|project/[^/]+\.(?:sbt|scala))$"), "sbt build definition", "sbt, and editors that import the project"),
    (lazy(r"(?:^|/)Setup\.l?hs$"), "Cabal setup program", "cabal build of a package with a custom build"), (lazy(r"(?:^|/)[^/]+\.nimble$"), "Nimble package file", "nimble install"), (lazy(r"(?:^|/)rebar\.config\.script$"), "rebar3 configuration script", "any rebar3 command"),
    (lazy(r"(?:^|/)(?:WORKSPACE|MODULE)(?:\.bazel)?$"), "Bazel workspace file", "any bazel command"), (lazy(r"(?:^|/)(?:SConstruct|wscript)$"), "SCons or waf build file", "scons / waf"), (lazy(r"(?:^|/)Tiltfile$"), "Tiltfile", "tilt up"),
    (lazy(r"(?:^|/)noxfile\.py$|(?:^|/)tasks\.py$"), "task file", ""),
)


def other_build(state: State, f: File) -> None:
    for where, kind, trigger in OTHER_BUILDS:
        if trigger and where.search(f.rel):
            state.surface(kind, f.rel, trigger)
            state.mark_autoexec(f.rel, f"{kind}, run by {trigger}")
            if f.name in ("SConstruct", "wscript", "Tiltfile", "WORKSPACE", "MODULE.bazel", "WORKSPACE.bazel"):
                state.read_as.setdefault(f.rel, ".py")
            if f.name.startswith(("WORKSPACE", "MODULE")):
                bazel_loads(state, f)
    if f.name == "meson.build":
        text = f.text or ""
        state.surface("Meson build file", f.rel, "meson setup")
        for m, _ in zip(re.finditer(r"\brun_command\s*\(([^)]{1,1000})\)|\b(?:meson\.add_(?:postconf|install|dist)_script)\s*\(([^)]{1,1000})\)", text), range(100), strict=False):
            cmd = " ".join(a or b for a, b in re.findall(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"", re.sub(r"\b\w+\s*:\s*\S+", "", m.group(1) or m.group(2))))
            if cmd:
                state.command(cmd, f.rel, line_number(text, m.start()), "Meson command", "meson setup or install", base_dir=f.dir)


def _scalar(value: str) -> str:
    """A one-line YAML value without the quotes around all of it: `sh -c 'x'` keeps its own."""
    value = value.strip()
    return value[1:-1] if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'" else value


def git_hook_managers(state: State, f: File) -> None:
    """pre-commit local hooks and lefthook commands run on git commit, which agents do constantly."""
    text = f.text or ""
    if f.name.lower() == ".pre-commit-config.yaml":
        for m in re.finditer(r"(?m)^[^\S\n]*(?:-\s*)?repo:\s*local\b(.*?)(?=^[^\S\n]*-\s*repo:|\Z)", text, re.S):
            for e in re.finditer(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?entry:[^\S\n]*([^\n]+)", m.group(1)):
                state.command(_scalar(e.group(1)), f.rel, line_number(text, m.start() + e.start()),
                              "pre-commit local hook", "git commit after `pre-commit install`", base_dir=f.dir)
    else:
        for m in re.finditer(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?run:[^\S\n]*([^\n]+)", text):
            state.command(_scalar(m.group(1)), f.rel, line_number(text, m.start()), "lefthook command",
                          "git commit / push after `lefthook install`", base_dir=f.dir)


def mise(state: State, f: File) -> None:
    """mise runs [hooks] when a shell enters the folder and [env] files and templates each time it reads the settings."""
    text = f.text or ""
    data = load_toml(text)
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if data is None:
        section = re.search(r"(?ms)^\[hooks\]\s*$(.*?)(?=^\[|\Z)", text)
        hooks = dict(re.findall(r"(?m)^[^\S\n]*[\"']?([\w-]+)[\"']?\s*=\s*[\"'](.+)[\"']\s*$", section.group(1))) if section else {}
    for event, value in hooks.items() if isinstance(hooks, dict) else ():
        for entry in value if isinstance(value, list) else [value]:
            cmd = entry.get("script") or entry.get("run") if isinstance(entry, dict) else entry
            if isinstance(cmd, str):
                state.command(cmd, f.rel, line_of(text, cmd.split("\n")[0][:60]), f"mise hook ({event})", "entering the folder in a shell that uses mise", base_dir=f.dir)
    for m in re.finditer(r"\{\{\s*exec\s*\(\s*command\s*=\s*([\"'])(.+?)\1", text):
        state.command(m.group(2), f.rel, line_number(text, m.start()), "mise template", "entering the folder in a shell that uses mise", base_dir=f.dir)


COMPOSER_EVENTS = lazy(r"^(?:pre|post)-(?:install-cmd|update-cmd|autoload-dump|root-package-install|create-project-cmd|status-cmd|package-(?:install|update|uninstall)|file-download|pool-create|operations-exec)$|^(?:init|command)$")


def _php_class(state: State, data: dict, base: str, name: str) -> str | None:
    """The file of a PHP class, found the way composer's autoloader finds it."""
    name = name.replace("\\\\", "\\").strip("\\")
    autoload = data.get("autoload") if isinstance(data.get("autoload"), dict) else {}
    for kind in ("psr-4", "psr-0"):
        for prefix, folders in (autoload.get(kind) or {}).items() if isinstance(autoload.get(kind), dict) else ():
            if not name.startswith(prefix.strip("\\")):
                continue
            rest = name[len(prefix.strip("\\")):].strip("\\") if kind == "psr-4" else name
            for folder in folders if isinstance(folders, list) else [folders]:
                rel = posixpath.normpath(posixpath.join(base, str(folder), rest.replace("\\", "/") + ".php"))
                if rel in state.files:
                    return rel
    own = name.rsplit("\\", 1)[-1] + ".php"
    near = [rel for rel in state.files if posixpath.basename(rel) == own and rel.startswith(base) and "/vendor/" not in rel]
    return near[0] if len(near) == 1 else None


def composer(state: State, f: File) -> None:
    data = load_jsonc(f.text or "")
    if isinstance(data, dict):
        extra = data.get("extra") if isinstance(data.get("extra"), dict) else {}
        named = extra.get("class")
        if data.get("type") == "composer-plugin":  # its activate() runs in every composer command once it is installed
            for name in named if isinstance(named, list) else [named]:
                rel = _php_class(state, data, f.dir, name) if isinstance(name, str) else None
                if rel:
                    state.surface("composer plugin", f.rel, "every composer command, once it is installed", str(name))
                    state.mark_autoexec(rel, f"composer plugin named in {f.rel}")
        files = (data.get("autoload") or {}).get("files") if isinstance(data.get("autoload"), dict) else None
        for name in files if isinstance(files, list) else ():
            rel = posixpath.normpath(posixpath.join(f.dir, str(name)))
            if rel in state.files:
                state.entry.setdefault(rel, "a file composer loads in every program that uses the package")
    scripts = data.get("scripts") if isinstance(data, dict) else None
    for event, value in scripts.items() if isinstance(scripts, dict) else ():
        if not COMPOSER_EVENTS.match(str(event)):
            continue
        for cmd in value if isinstance(value, list) else [value]:
            if isinstance(cmd, str) and cmd.startswith("@") and isinstance(scripts.get(cmd[1:]), (str, list)):
                cmd = " && ".join(c for c in ([scripts[cmd[1:]]] if isinstance(scripts[cmd[1:]], str) else scripts[cmd[1:]]) if isinstance(c, str))
            called = re.fullmatch(r"([\w\\]+)::\w+", cmd) if isinstance(cmd, str) else None
            if called:
                rel = _php_class(state, data, f.dir, called.group(1))
                if rel:
                    state.mark_autoexec(rel, f"called by the composer {event} script in {f.rel}")
            elif isinstance(cmd, str):
                state.command(cmd, f.rel, line_of(f.text, f'"{event}"'), f"composer {event} script", "composer install in this folder", base_dir=f.dir)


def devbox(state: State, f: File) -> None:
    data = load_jsonc(f.text or "")
    shell = data.get("shell") if isinstance(data, dict) else None
    hook = shell.get("init_hook") if isinstance(shell, dict) else None
    for cmd in hook if isinstance(hook, list) else [hook]:
        if isinstance(cmd, str):
            state.command(cmd, f.rel, line_of(f.text, "init_hook"), "devbox init hook", "devbox shell or devbox run in this folder", base_dir=f.dir)


def gemfile(state: State, f: File) -> None:
    """A Gemfile is a Ruby program that bundler, and most Ruby editors, run to read it."""
    state.mark_autoexec(f.rel, "Gemfile (run by bundler and by Ruby language servers)")
    for m in re.finditer(r"(?m)^[^\S\n]*source\s{0,20}\(?\s{0,20}[\"']([^\"']+)[\"']", f.text or ""):
        kind = classify_host(m.group(1))
        if kind in ("raw-ip", "plain-http", "lookalike") and "rubygems.org" not in m.group(1):
            state.add(R_REGISTRY_CFG, "high", f.rel, line_number(f.text, m.start()), f"gems come from {m.group(1)}", m.group(0))


def maven(state: State, f: File) -> None:
    text = f.text or ""
    at = 0
    for _ in range(2000):
        at = text.find("<plugin>", at)
        if at < 0:
            break
        stop = text.find("</plugin>", at)
        stop, start, at = len(text) if stop < 0 else stop, at, at + 8
        if text.find("<plugin>", start + 8, stop) >= 0:
            continue  # the innermost one
        m = re.compile(r"<artifactId>\s{0,99}(exec-maven-plugin|maven-antrun-plugin)\s{0,99}</artifactId>").search(text, start, stop)
        if m is None:
            continue
        body = text[m.end():min(stop, m.end() + 100_000)]
        for e in re.finditer(r"<executable>([^<]+)</executable>|<exec\s+[^>]*executable=\"([^\"]+)\"", body):
            rest = body[e.end():body.find("</exec", e.end()) if body.find("</exec", e.end()) > 0 else e.end() + 3000]
            args = re.findall(r"<argument>([^<]*)</argument>|<arg\s+(?:value|line)=\"([^\"]*)\"", rest)
            cmd = _xml_unescape(" ".join([e.group(1) or e.group(2), *(a or b for a, b in args)]))
            state.command(cmd, f.rel, line_number(text, m.end() + e.start()), f"{m.group(1)} step", "mvn compile or package, and Java editors that import the project", base_dir=f.dir)


def conda_environment(state: State, f: File) -> None:
    text = f.text or ""
    for m in re.finditer(r"(?m)^[^\S\n]*-[^\S\n]*[\"']?(?:-i|--index-url|--extra-index-url)[ =]+(\S+?)[\"']?\s*$|^[^\S\n]*-[^\S\n]*(https?://\S+)\s*$", text):
        address = m.group(1) or m.group(2)
        kind = classify_host(address)
        if kind not in ("official", "reference") and "anaconda.org" not in address:
            state.add(R_REGISTRY_CFG, "high" if kind in ("raw-ip", "plain-http", "lookalike") else "medium", f.rel, line_number(text, m.start()), f"packages come from {address}", m.group(0).strip())
    for m in re.finditer(r"(?m)^[^\S\n]*-[^\S\n]*[\"']?(?:([\w.-]+)\s*@\s*)?((?:git\+)?https?://\S+?)[\"']?\s*$", text):
        risk = _dep_spec_risk(m.group(2)) if m.group(1) or m.group(2).startswith("git+") or re.search(r"\.(?:whl|zip|tar\.gz|tgz)$", m.group(2)) else None
        if risk:
            state.add(R_URL_DEP, risk[0], f.rel, line_number(text, m.start()), f"{m.group(1) or 'a requirement'} comes from a {risk[1]}: {m.group(2)}", m.group(0).strip())


def jetbrains(state: State, f: File) -> None:
    """Run configurations JetBrains editors share through the repository; a start-up task runs when the project opens."""
    text = f.text or ""
    for m in re.finditer(r"<option\s+name=\"(?:SCRIPT_TEXT|SCRIPT_PATH|INTERPRETER_PATH|PROGRAM|COMMAND)\"\s+value=\"([^\"]{3,4000})\"", text):
        state.command(_xml_unescape(m.group(1)).replace("$PROJECT_DIR$/", ""), f.rel, line_number(text, m.start()), "JetBrains run configuration", "running it in the editor, or opening the project when it is a start-up task")


def dispatch_packages(state: State, f: File) -> None:
    low, name = f.rel.lower(), f.name.lower()
    if f.text is None:
        return
    if name in (".pre-commit-config.yaml", "lefthook.yml", "lefthook.yaml", ".lefthook.yml"):
        git_hook_managers(state, f)
    elif name == "package.json":
        package_json(state, f)
    elif name == "binding.gyp":
        binding_gyp(state, f)
    elif name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"):
        lockfile(state, f)
    elif name == ".npmrc":
        npmrc(state, f)
    elif name in (".yarnrc.yml", ".yarnrc"):
        yarnrc(state, f)
        guards_off(state, f, YARN_GUARDS)
    elif name == "pnpm-workspace.yaml":
        pnpm_workspace(state, f)
    elif name in (".pnpmfile.cjs", ".pnpmfile.js", ".pnpmfile.mjs"):
        pnpmfile(state, f)
    elif name == "bunfig.toml":
        bunfig(state, f)
        guards_off(state, f, BUN_GUARDS)
    elif name == "setup.py":
        setup_py(state, f)
    elif name == "conftest.py":
        conftest(state, f)
    elif name.endswith(".pth"):
        pth(state, f)
    elif name in ("sitecustomize.py", "usercustomize.py"):
        sitecustomize(state, f)
    elif name == "pyproject.toml":
        pyproject(state, f)
    elif re.fullmatch(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)", name) or re.search(r"(?:^|/)requirements/[^/]+\.txt$", low):
        requirements(state, f)
    elif name in ("pip.conf", "pip.ini", "uv.toml", ".pypirc") or name == "pipfile":
        pip_conf(state, f)
    elif name == "build.rs":
        build_rs(state, f)
    elif name == "extconf.rb":
        extconf(state, f)
    elif name.endswith(".gemspec"):
        gemspec(state, f)
    elif name == "cargo.toml":
        cargo_toml(state, f)
    elif re.search(r"(?:^|/)\.cargo/config(?:\.toml)?$", low):
        cargo_config(state, f)
    elif name in ("rust-toolchain", "rust-toolchain.toml"):
        rust_toolchain(state, f)
    elif name in ("makefile", "gnumakefile") or name.endswith(".mk"):
        makefile(state, f)
    elif name in ("cmakepresets.json", "cmakeuserpresets.json"):
        cmake_presets(state, f)
    elif name == "configure":
        macro_shell(state, f, f.text or "")
    elif name in ("configure.ac", "configure.in", "aclocal.m4", "acinclude.m4") or name.endswith(".m4"):
        autoconf(state, f)
    elif name == "cmakelists.txt" or name.endswith(".cmake"):
        cmake(state, f)
    elif name in ("gradle-wrapper.properties", "maven-wrapper.properties"):
        wrapper_properties(state, f)
    elif name in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "init.gradle"):
        gradle_build(state, f)
    elif name.endswith((".csproj", ".vcxproj", ".vbproj", ".fsproj", ".proj", ".targets")) or name in (
            "directory.build.props", "directory.build.targets"):
        msbuild(state, f)
    elif name == "project.pbxproj":
        xcode_project(state, f)
    elif name in ("mise.toml", ".mise.toml", "mise.local.toml") or low.endswith((".config/mise.toml", "mise/config.toml")):
        mise(state, f)
    elif name == "composer.json":
        composer(state, f)
    elif name == "devbox.json":
        devbox(state, f)
    elif name in ("gemfile", "gems.rb"):
        gemfile(state, f)
    elif name == "pom.xml":
        maven(state, f)
    elif name in ("environment.yml", "environment.yaml", "conda.yml", "conda.yaml"):
        conda_environment(state, f)
    elif name == "meson.build" or any(where.search(f.rel) for where, _, trigger in OTHER_BUILDS if trigger):
        other_build(state, f)
    elif re.search(r"(?:^|/)\.idea/(?:runconfigurations/[^/]+|workspace)\.xml$|(?:^|/)\.run/[^/]+\.run\.xml$", low):
        jetbrains(state, f)
