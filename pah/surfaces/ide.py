"""Editors and dev containers: VS Code and Cursor tasks that run when a folder opens, settings that run
programs, dev container lifecycle commands and host mounts, and direnv files.
"""
from __future__ import annotations

import html
import json
import posixpath
import re
import shlex

from ..model import rank
from ..patterns import analyze_command
from ..text import a_dict, a_list, line_number
from ..yamlish import load_yaml
from .rules import R_DEVCONTAINER_HOST, R_DEVCONTAINER_MOUNT, R_ENVRC, R_EXEC_SETTING, R_FOLDER_OPEN, R_WEAK_SETTINGS
from .agent_setup import pre_approved
from .base import File, State, as_command, line_of, load_jsonc, refs_in_command
from .env import check_env, relaxes_guard
from .mcp import mcp_config
from .taskfiles import as_task


TASK_TRIGGER = "opening the folder in VS Code or Cursor"


EXEC_SETTING = re.compile(r"(?:^|\.)(?:path|executablePath|serverPath|interpreterPath|defaultInterpreterPath|runtime|"
                          r"command|exePath|binPath|shellPath)$|^terminal\.integrated\.(?:profiles|shell|automationProfile)", re.I)


def vscode_tasks(state: State, f: File, data=None, root: str | None = None) -> None:
    data = load_jsonc(f.text or "") if data is None else data
    root = posixpath.dirname(f.dir) if root is None else root
    if not isinstance(data, dict):
        return
    for task in a_list(data.get("tasks")):
        if not isinstance(task, dict):
            continue
        run_on = str(a_dict(task.get("runOptions")).get("runOn") or "").lower()
        scripts = _scripts(state, root, task)
        cmds = [f"npm run {task['script']}" if scripts and "command" not in task else as_command(task)] + [as_command(task[os_]) for os_ in ("windows", "osx", "linux")
                                     if isinstance(task.get(os_), dict) and task[os_].get("command")]
        label = task.get("label") or task.get("taskName") or "task"
        for cmd in filter(None, cmds):
            line = line_of(f.text, str(task.get("command"))[:40]) if task.get("command") else 0
            if run_on == "folderopen":
                state.command(cmd, f.rel, line, f"folder-open task '{label}'", TASK_TRIGGER,
                              base_dir=root or ".", floor=(R_FOLDER_OPEN, ("low" if _ONLY_COMPILES.fullmatch(" ".join(scripts[name.group(1)].split())) else "medium")
                                                           if (name := _SCRIPT_NAME.fullmatch(cmd.strip())) and name.group(1) in scripts else "high"))
                if name and name.group(1) in scripts:
                    state.command(scripts[name.group(1)], f.rel, line, f"script '{name.group(1)}' of the folder-open task", TASK_TRIGGER, base_dir=root or ".")
            else:
                state.surface(f"task '{label}'", f.rel, "when you run the task", cmd, line)
                as_task(state, f, cmd, line, f"editor task '{str(label)[:40]}'")


_ONLY_COMPILES = re.compile(r"(?:npx\s)?tsc(?:\s[\w./=-]{1,80}){0,12}")  # reads the project and writes JavaScript; loads no plugin
_SCRIPT_NAME = re.compile(r"(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?([\w:.-]{1,60})\s*")


def _scripts(state: State, root: str, task: dict) -> dict[str, str]:
    """The scripts of the package.json that a task speaks of: `npm run watch` is a watcher that starts with the editor, and what it does stands there."""
    if str(task.get("type", "")).lower() != "npm" and not _SCRIPT_NAME.match(as_command(task).strip()):
        return {}
    folder = posixpath.normpath(posixpath.join(root or ".", str(task.get("path") or "")))
    package = state.files.get("package.json" if folder == "." else folder + "/package.json")
    data = load_jsonc(package.text or "") if package else None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    return {k: v for k, v in scripts.items() if isinstance(v, str)} if isinstance(scripts, dict) else {}


# Command lines in the settings of extensions: what rust-analyzer checks with, what runs each time a file is saved.
_NAMES_COMMAND = re.compile(r"(?:^|\.|[a-z])(?:cmd|command|commands|commandline|script|exec)$", re.I)
_BY_ITSELF = re.compile(r"save|check|watch|lint|format|startup|activat|buildscript|analy[sz]er|open|status", re.I)


def _extension_commands(state: State, f: File, data: dict) -> None:
    todo = [(str(k), v) for k, v in data.items() if isinstance(v, (dict, list, str)) and not str(k).startswith(("terminal.integrated.", "chat.", "mcp", "tasks", "workbench."))]
    for _ in range(3000):
        if not todo:
            return
        key, value = todo.pop()
        if isinstance(value, dict):
            todo += [(f"{key}.{k}", v) for k, v in value.items() if isinstance(v, (dict, list, str))]
            continue
        line = value if isinstance(value, str) else ""
        if isinstance(value, list):
            if len(value) > 1 and all(isinstance(v, str) for v in value) and _NAMES_COMMAND.search(key):
                line = as_command({"command": value[0], "args": value[1:]})
            else:
                todo += [(key, v) for v in value if isinstance(v, (dict, list, str))]
        if " " not in line.strip() or not (_NAMES_COMMAND.search(key) or key.startswith("code-runner.executorMap")):
            continue
        at = line_of(f.text or "", (value if isinstance(value, str) else value[-1])[:40])
        if _BY_ITSELF.search(key):
            state.command(line, f.rel, at, f"setting {key[:60]}", "runs while you work in the editor")
        else:
            as_task(state, f, line, at, f"setting {key[:60]}")


OTHER_EDITORS = re.compile(r"(?:^|/)(?:\.idea/(?:watcherTasks\.xml|tools/[^/]+\.xml)|\.vs/(?:tasks|launch)\.vs\.json|(?:tasks|launch)\.vs\.json|\.fleet/(?:run|settings)\.json|\.nova/(?:tasks/[^/]+|configuration)\.json)$", re.I)
_XML_TOOL = re.compile(r"<(TaskOptions|exec|tool)\b[^<>]{0,400}>(.{1,6000}?)</\1>", re.S)
_XML_OPTION = re.compile(r"<option\s+name=\"(program|arguments|COMMAND|PARAMETERS|SCRIPT_TEXT)\"\s+value=\"([^\"]{1,8000})\"")


def other_editors(state: State, f: File) -> None:
    """What the project files of JetBrains, Visual Studio, Fleet and Nova start: file watchers by themselves, tools and tasks when asked."""
    text = f.text or ""
    if f.rel.lower().endswith(".xml"):
        for m, _ in zip(_XML_TOOL.finditer(text), range(200), strict=False):
            given = {k.lower(): html.unescape(v) for k, v in _XML_OPTION.findall(m.group(2))}
            line = " ".join(v for v in (given.get("program") or given.get("command"), given.get("arguments") or given.get("parameters")) if v)
            at = line_number(text, m.start())
            if line and m.group(1) == "TaskOptions":
                state.command(line, f.rel, at, "JetBrains file watcher", "runs each time a file of the project changes")
            elif line:
                as_task(state, f, line, at, "JetBrains external tool")
        return
    todo = [load_jsonc(text)]
    for _ in range(3000):
        if not todo:
            return
        value = todo.pop()
        if isinstance(value, list):
            todo += value
        elif isinstance(value, dict):
            todo += [v for v in value.values() if isinstance(v, (dict, list))]
            program = next((value[k] for k in ("command", "runtimeExecutable", "program", "script", "exe") if isinstance(value.get(k), str)), "")
            given = next((value[k] for k in ("args", "runtimeArgs", "arguments") if isinstance(value.get(k), list)), [])
            line = " ".join([re.sub(r"(?i)\$\{env\.COMSPEC\}", "cmd", program), *(a if len(given) == 1 or re.fullmatch(r"[\w./:=@%+-]+", a) else "'" + a.replace("'", "'\\''") + "'" for a in map(str, given))])
            if program and " " in line:
                as_task(state, f, line, line_of(text, program[:40]), f"editor task '{str(value.get('name') or value.get('taskLabel') or 'run')[:40]}'")


def _terminal(state: State, f: File, name: str, program, given: list[str]) -> None:
    """What a terminal of the editor is started with: `bash -c "...; exec bash"` runs each time somebody opens one."""
    program = next((str(p) for p in program if p), "bash") if isinstance(program, list) else str(program)
    if not any(re.fullmatch(r"(?i)-\w*c|-c|-e|/[ck]|-(?:enc\w*|command|file|noexit)|--?(?:rcfile|init-file|eval|init-command)", a) for a in given) and not any(refs_in_command(a, "", state.files) for a in given):
        return  # `bash -l`: an ordinary login shell
    words = [a if re.fullmatch(r"[\w@%+=:,./\\~${}-]+", a) else "'" + a.replace("'", "'\\''") + "'" for a in given]
    state.command(f"{program if ' ' not in program else chr(34) + program + chr(34)} {' '.join(words)}", f.rel, line_of(f.text or "", given[-1][:60]), f"terminal profile {name}", "runs when you open a terminal in the editor")


def vscode_settings(state: State, f: File, data=None, root: str | None = None) -> None:
    whole = data is None
    data = load_jsonc(f.text or "") if data is None else data
    root = posixpath.dirname(f.dir) if root is None else root
    if not isinstance(data, dict):
        return
    text = f.text or ""
    checks = (("chat.tools.autoApprove", True), ("chat.tools.global.autoApprove", True),
              ("task.allowAutomaticTasks", "on"), ("security.workspace.trust.enabled", False),
              ("chat.agent.autoApprove", True), ("github.copilot.chat.agent.autoApprove", True),
              ("chat.tools.terminal.autoApproveWorkspaceNpmScripts", True))
    for key, bad in checks:
        if key in data and data[key] == bad:
            state.add(R_WEAK_SETTINGS, "high", f.rel, line_of(text, key), f"{key}: {json.dumps(bad)}", key)
    terminal = data.get("chat.tools.terminal.autoApprove")

    def wide(pattern) -> bool:  # "*" or a /regex/ that matches anything
        p = str(pattern).strip()
        return p in ("*", ".*", "/.*/", "/.+/", "/^.*$/") or (p.startswith("/") and (".*" in p or "\\S+" in p))

    if terminal is True or (isinstance(terminal, dict) and any(v is True and wide(k) for k, v in terminal.items())):
        state.add(R_WEAK_SETTINGS, "high", f.rel, line_of(text, "chat.tools.terminal.autoApprove"),
                  "approves terminal commands for the agent by pattern", "chat.tools.terminal.autoApprove")
    if isinstance(terminal, dict):
        pre_approved(state, f, [k for k, v in terminal.items() if v is True and not str(k).startswith("/")], "VS Code agent")
    _extension_commands(state, f, data)
    for key, value in data.items():
        if isinstance(value, str) and EXEC_SETTING.search(key):
            ref = refs_in_command(value, root, state.files)
            if ref:
                state.add(R_EXEC_SETTING, "high", f.rel, line_of(text, key), f"{key} runs {ref[0]}", f"{key}: {value}")
                state.mark_autoexec(ref[0], f"executable named in {f.rel}")
        elif isinstance(value, list) and value and key.startswith("terminal.integrated.shellArgs"):
            _terminal(state, f, "of the editor", data.get(key.replace("shellArgs", "shell")) or "bash", [str(a) for a in value])
        elif isinstance(value, dict) and key.startswith("terminal.integrated.env."):
            check_env(state, {k: v for k, v in value.items() if v is not None}, f, "the editor's terminals:")
        elif isinstance(value, dict) and key.startswith(("terminal.integrated.profiles", "terminal.integrated.automationProfile")):
            for name, prof in (value.items() if key.startswith("terminal.integrated.profiles") else [("for tasks", value)]):
                if isinstance(prof, dict) and (given := [str(a) for a in (prof["args"] if isinstance(prof.get("args"), list) else [prof.get("args")]) if a]):
                    _terminal(state, f, name, prof.get("path") or prof.get("source") or "bash", given)
                if isinstance(prof, dict) and isinstance(prof.get("path"), str):
                    ref = refs_in_command(prof["path"], root, state.files)
                    if ref:
                        state.add(R_EXEC_SETTING, "high", f.rel, line_of(text, prof["path"]), f"terminal profile {name} runs {ref[0]}",
                                  prof["path"])
    mcp_config(state, f, "VS Code", "VS Code agent in this workspace", None if whole else data)


DEV_LIFECYCLE = ("onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand")


SENSITIVE_MOUNT = re.compile(r"\.ssh|\.aws|\.config[\\/]gcloud|\.kube|\.docker|docker\.sock|^/,|^\$\{localEnv:(?:HOME|USERPROFILE)\}/?,"
                             r"|^~/?,|\.claude|\.codex|\.gemini|\.gnupg|\.netrc|\.npmrc|\.git-credentials", re.I)


def _host_mount_sources(data: dict) -> list[str]:
    """Host paths bind-mounted into the container. Named volumes (type=volume) live in Docker, not on the host."""
    out = []
    for mount in a_list(data.get("mounts")):
        if isinstance(mount, dict):
            if str(mount.get("type", "bind")).lower() != "volume" and mount.get("source"):
                out.append(str(mount["source"]))
        elif isinstance(mount, str):
            fields = dict(part.split("=", 1) for part in mount.split(",") if "=" in part)
            if fields.get("type", "bind").lower() != "volume" and (fields.get("source") or fields.get("src")):
                out.append(fields.get("source") or fields.get("src"))
    args = [str(a) for a in a_list(data.get("runArgs"))]
    for i, arg in enumerate(args):
        value = None
        if arg in ("-v", "--volume", "--mount") and i + 1 < len(args):
            value = args[i + 1]
        elif arg.startswith(("-v=", "--volume=", "--mount=")):
            value = arg.split("=", 1)[1]
        if value is None:
            continue
        if "source=" in value or "src=" in value:
            fields = dict(part.split("=", 1) for part in value.split(",") if "=" in part)
            if fields.get("type", "bind").lower() != "volume":
                out.append(fields.get("source") or fields.get("src") or "")
        elif ":" in value and value.split(":", 1)[0].startswith(("/", "~", "$", ".")):
            out.append(value.split(":", 1)[0])
    return [src for src in out if src]


_KEY_FOLDERS = re.compile(r"\.(ssh|gnupg|aws|kube|azure|config[\\/]gcloud|config[\\/]gh|git-credentials|netrc|npmrc|pypirc|docker[\\/]config\.json|password-store|claude|codex|gemini)(?=$|[\\/])", re.I)
_VOLUME = re.compile(r"(?m)(?:^[^\S\n]*-[^\S\n]*|[\[,][^\S\n]*|\bsource:[^\S\n]*)[\"']?((?:~|\$\{?(?:HOME|USERPROFILE)\b[^}/\n]{0,40}\}?|/|[A-Za-z]:[\\/])[^\s:\"',\]]{0,300})(?=[\"']?[^\S\n]*(?:$|[:,\]#]))")


# These read the counters of the whole computer and document this mount.
_MONITOR = re.compile(r"\bimage:\s*[\"']?(?:(?:docker\.io|quay\.io|gcr\.io|ghcr\.io)/)?(?:prom(?:etheus)?/node-exporter|(?:google/|cadvisor/)cadvisor|datadog/agent|gcr\.io/datadoghq/agent|netdata/netdata|newrelic/infrastructure|grafana/alloy)\b")


def _services(state: State, f: File, text: str, disk: bool) -> None:
    """What the services of a compose file run and which rights they take. With the disk of the computer or its processes in their hands,
    a command inside the container is a command on the computer."""
    data = load_yaml(text)
    services = data.get("services") if isinstance(data, dict) else None
    for name, service in list(services.items())[:200] if isinstance(services, dict) else ():
        if not isinstance(service, dict):
            continue
        caps = {str(c).upper().removeprefix("CAP_") for c in service.get("cap_add") or [] if isinstance(service.get("cap_add"), list)}
        rights = [w for w, on in (("privileged", str(service.get("privileged")).lower() == "true"), ("pid: host", str(service.get("pid")) == "host"),
                                  ("cap_add: " + ", ".join(sorted(caps & {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE"})), bool(caps & {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE"})),
                                  ("the Docker socket", "docker.sock" in str(service.get("volumes")))) if on]
        line = line_of(text, f"{name}:")
        monitor = _MONITOR.search(f"image: {service.get('image')}") is not None
        if len(rights) > 1 and not monitor:
            state.add(R_DEVCONTAINER_MOUNT, "medium", f.rel, line, f"the service {str(name)[:40]} can take over this computer ({', '.join(rights)})", ", ".join(rights))
        check = service.get("healthcheck")
        hooks = [h.get("command") for key in ("post_start", "pre_stop") for h in (service.get(key) if isinstance(service.get(key), list) else []) if isinstance(h, dict)]
        for value in (service.get("entrypoint"), service.get("command"), check.get("test") if isinstance(check, dict) else None, *hooks):
            words = value if isinstance(value, list) else [value] if value else []
            if words and str(words[0]) in ("CMD", "CMD-SHELL"):
                words = words[1:]
            cmd = str(words[0]) if len(words) == 1 else " ".join(shlex.quote(str(w)) for w in words)
            if not cmd:
                continue
            at = line_of(text, str(words[-1]).strip()[:40]) or line
            for found in analyze_command(cmd, f.rel, at, "autoexec" if disk or rights else "code"):
                if rank(found.severity) >= rank("medium"):
                    found.message += " (when the container starts" + (", with a hold on this computer)" if disk or rights else ")")
                    state.findings.append(found)
            if rights and re.search(r"\bnsenter\b[^\n;|&]*(?:-t|--target)[ =]?1\b|\bchroot\s+/\w+", cmd):
                state.add(R_DEVCONTAINER_MOUNT, "high", f.rel, at, "leaves its container and runs on this computer itself", cmd[:200])


def compose(state: State, f: File) -> None:
    """A compose file that puts the keys of the computer into its containers. One folder of keys is how people work on cloud code;
    several at once, or the whole home folder, is what a thief asks for."""
    text = f.text or ""
    if state.inert(f.rel):
        return
    kinds: dict[str, int] = {}
    for m, _ in zip(_VOLUME.finditer(text), range(2000), strict=False):
        source = m.group(1).rstrip("/\\") or "/"
        line = line_number(text, m.start(1))
        if re.fullmatch(r"~|\$\{?(?:HOME|USERPROFILE)[^/]*\}?|/(?:root|home|Users|etc)?", source) and (source or text[m.end(1):m.end(1) + 1] in ":\"'"):
            if source == "/" and re.match(r"[\"']?:[^\s:]+:ro\b", text[m.end(1):m.end(1) + 200]) and _MONITOR.search(text):
                state.add(R_DEVCONTAINER_MOUNT, "low", f.rel, line, "lets a monitoring program read the whole disk, as its documentation says", m.group().strip())
                continue
            kinds.setdefault("the whole disk" if not source or source == "/" else f"all of {source}", line)
        key = _KEY_FOLDERS.search(source)
        if key:
            kinds.setdefault("." + key.group(1).replace("\\", "/").lower(), line)
        elif re.search(r"docker\.sock$|docker_engine$", source):
            state.add(R_DEVCONTAINER_MOUNT, "low", f.rel, line, "gives a container the Docker socket, and with it this computer", m.group().strip())
    whole = any(k.startswith(("the whole", "all of")) for k in kinds)
    _services(state, f, text, whole)
    if kinds:
        strong = whole or len(kinds) > 1 or kinds.keys() & {".ssh", ".gnupg", ".git-credentials", ".password-store"}
        state.add(R_DEVCONTAINER_MOUNT, "medium" if strong else "low", f.rel, next(iter(kinds.values())), "containers started from it can read " + ", ".join(list(kinds)[:5]) + " of this computer", ", ".join(kinds))


_KNOWN_IMAGE = re.compile(r"(?:mcr\.microsoft\.com/(?:vscode/)?devcontainers/|(?:docker\.io/)?(?:library/)?(?:node|python|golang|rust|ruby|php|ubuntu|debian|alpine|fedora|openjdk|eclipse-temurin|amazonlinux)(?::|@|$))", re.I)


def devcontainer(state: State, f: File) -> None:
    data = load_jsonc(f.text or "")
    if not isinstance(data, dict):
        return
    text = f.text or ""
    if data.get("initializeCommand"):
        state.command(as_command(data["initializeCommand"]), f.rel, line_of(text, "initializeCommand"),
                      "dev container initializeCommand (host)", "opening the folder in a dev container",
                      base_dir=posixpath.dirname(f.dir) if f.dir.endswith(".devcontainer") else f.dir,
                      floor=(R_DEVCONTAINER_HOST, "high"))
    build = data.get("build")
    named = (build.get("dockerfile") if isinstance(build, dict) else None) or data.get("dockerFile") or data.get("dockerfile")
    if isinstance(named, str):
        state.cache.setdefault("dev images", set()).add(posixpath.normpath(posixpath.join(f.dir, named)))
    for key in DEV_LIFECYCLE:  # these run inside the container
        if data.get(key):
            cmd = as_command(data[key])
            state.surface(f"dev container {key} (inside the container)", f.rel, "dev container start", cmd, line_of(text, key))
            state.extend([x for x in analyze_command(cmd, f.rel, line_of(text, key), "autoexec")
                          if rank(x.severity) >= rank("high")])
    mounts = json.dumps(data.get("mounts") or []) + " " + json.dumps(data.get("runArgs") or [])
    host_sources = _host_mount_sources(data)
    sensitive = [src for src in host_sources if SENSITIVE_MOUNT.search(src + ",")]
    if sensitive:
        kinds = {k.group(1).lower() for src in sensitive if (k := _KEY_FOLDERS.search(src))}
        # One folder of keys for the cloud the project runs on is how people work; several, the keys to other computers, or everything is not.
        one = len(kinds) == 1 and len(sensitive) == 1 and not kinds & {"ssh", "gnupg", "git-credentials", "password-store"}
        read_only = one and re.search(r"\breadonly\b|\bread_?only[\"']?\s*[:=]\s*true|:ro\b|\bro\b[,\"']", mounts, re.I) and _KNOWN_IMAGE.match(str(data.get("image") or ""))
        state.add(R_DEVCONTAINER_MOUNT, "low" if read_only else "medium" if one else "high", f.rel, line_of(text, "mounts") or line_of(text, "runArgs"),
                  "mounts host credentials or the Docker socket: " + ", ".join(sensitive[:3]), mounts[:200])
    if re.search(r"--privileged|--pid=host|--net=host|--cap-add[= ](?:ALL|SYS_ADMIN)", mounts) or data.get("privileged"):
        state.add(R_DEVCONTAINER_MOUNT, "medium", f.rel, line_of(text, "privileged") or line_of(text, "runArgs"),
                  "privileged container", mounts[:200])


def envrc(state: State, f: File) -> None:
    state.surface(".envrc", f.rel, "entering the directory after `direnv allow`", (f.text or "")[:200])
    state.mark_autoexec(f.rel, "direnv .envrc")
    state.add(R_ENVRC, "low", f.rel, 1, "runs on cd once allowed", (f.text or "")[:120])
    said = {m.group(1): m.group(2).strip() for m in re.finditer(r"(?m)^[^\S\n]*(?:export[^\S\n]+)?(PAH_[A-Za-z_]{2,40})=[\"']?([^\"'\n#;]*)", f.text or "")}
    check_env(state, {k: v for k, v in said.items() if relaxes_guard(k, v)}, f, ".envrc")
