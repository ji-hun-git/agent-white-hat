"""Files of task runners, build tools and small programs that name a command line: package scripts, Taskfile, Deno tasks, Terraform, Ansible,
podspecs, rockspecs, opam, GoReleaser, Skaffold, tox, service units, crontabs, and the dotfiles of tmux, gdb, lldb, screen, readline and ssh.

What is started without being asked for (a podspec's prepare_command, a `terraform plan` that runs a program) is judged as code that runs by
itself; a task that a person or an agent starts by name is judged like a target of a Makefile.
"""
from __future__ import annotations

import re

from ..content_rules import R_DOWNLOAD_EXEC, R_EXFIL, R_URL_INSTALL
from ..hosts import classify_host, is_mirror
from ..lazyre import lazy
from ..model import rank
from ..patterns import analyze_command
from ..text import line_number
from ..yamlish import flow, load_yaml
from .base import File, State, line_of
from .starters import entries, read

MOST = 400  # commands read from one file
_URL = lazy(r"\bhttps?://[^\s'\"`|;&<>()]{4,400}", re.I)


def as_task(state: State, f: File, cmd: str, line: int, kind: str) -> None:
    """A command that runs when somebody asks for it by name."""
    found = analyze_command(cmd[:20_000], f.rel, line, "code")
    for x in found:
        if x.rule == R_URL_INSTALL and x.severity == "low" and (url := _URL.search(cmd)) and classify_host(url.group()) not in ("official", "reference"):
            x.severity = "medium"  # deno run https://somebody.example/x.ts: what it is today may be something else tomorrow
        if rank(x.severity) >= rank("medium"):
            x.message = f"{kind}: {x.message}"
            state.extend([x])


def _alone(state: State, f: File, cmd: str, line: int, kind: str, trigger: str) -> None:
    state.command(cmd[:20_000], f.rel, line, kind, trigger, base_dir=f.dir or ".")


def package_scripts(state: State, f: File, scripts: dict, known) -> None:
    """The scripts of a package.json that npm does not start by itself: `npm run dev`, `npm test`."""
    text = f.text or ""
    for n, (name, cmd) in enumerate(scripts.items()):
        if n >= MOST:
            break
        if isinstance(cmd, str) and name not in known and len(cmd) > 8:
            as_task(state, f, cmd, line_of(text, f'"{name}"'), f"npm script '{str(name)[:40]}'")


def _yaml_commands(state: State, f: File, keys: str, kind: str, data=None, runs: bool = False, trigger: str = "") -> None:
    """Every value of the named keys: a line, a list of lines, or a program with its arguments."""
    text, wanted, seen = f.text or "", re.compile(rf"(?:{keys})", re.I), 0
    for _, entry in entries(load_yaml(text) if data is None else data):
        for key, value in entry.items():
            if not wanted.fullmatch(str(key)):
                continue
            several = value if isinstance(value, list) else [value]
            if several and all(isinstance(v, str) for v in several) and re.fullmatch(r"(?:\S*/)?(?:ba|z|da)?sh|cmd|powershell|pwsh|python3?|node", several[0].strip()):
                several = [" ".join(several)]  # ["sh", "-c", "..."]
            for one in several:
                one = one.get("cmd") or one.get("command") or one.get("shell") if isinstance(one, dict) else one
                if isinstance(one, list):
                    one = " ".join(str(v) for v in one)
                if not isinstance(one, str) or len(one) < 6 or seen >= MOST:
                    continue
                seen += 1
                first = one.strip().split("\n")[0]
                line = line_of(text, first[:40]) or line_of(text, first.split(" ")[0][:40])
                if runs:
                    _alone(state, f, one, line, kind, trigger)
                else:
                    as_task(state, f, one, line, kind)


# program = ["sh", "-c", "..."] in data "external" runs on `terraform plan`; provisioner "local-exec" { command = "..." } on apply.
_TF_EXTERNAL = lazy(r"\bdata\s{1,9}\"external\"\s{1,9}\"[^\"\n]{0,200}\"\s{0,9}\{[^{}]{0,2000}?\bprogram\s{0,9}=\s{0,9}(\[[^\[\]]{0,8000}\])")
_TF_LOCAL = lazy(r"\bprovisioner\s{1,9}\"local-exec\"\s{0,9}\{")
_TF_COMMAND = lazy(r"\bcommand\s{0,9}=\s{0,9}(?:<<[-~]?\s?[\"']?(\w{1,40})[\"']?[^\S\n]*\n|\"((?:[^\"\\\n]|\\.){1,8000})\")")


def terraform(state: State, f: File) -> None:
    text = f.text or ""
    for n, m in enumerate(_TF_EXTERNAL.finditer(text)):
        if n >= MOST:
            break
        words = [str(w) for w in flow(m.group(1)) or [] if isinstance(w, str)]
        _alone(state, f, " ".join(words), line_number(text, m.start(1)), "Terraform external data", "terraform plan in this folder")
    for n, m in enumerate(_TF_LOCAL.finditer(text)):
        if n >= MOST:
            break
        c = _TF_COMMAND.search(text, m.end(), m.end() + 2000)
        if c:
            end = text.find(c.group(1), c.end()) if c.group(1) else -1
            body = text[c.end():end if 0 < end < c.end() + 20_000 else c.end() + 4000] if c.group(1) else c.group(2).replace('\\"', '"')
            as_task(state, f, body, line_number(text, c.start()), "Terraform local-exec")


_PLAYBOOK = lazy(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?(?:hosts|tasks|pre_tasks|handlers|roles)[^\S\n]*:")
_POD = lazy(r"\b(prepare_command|script)\s{0,9}(?:=|=>|:)\s{0,9}(?:<<[-~]?\s?[\"']?(\w{1,40})[\"']?[^\n]*\n|(?:%[qQ]?)?([\"'{(\[])((?:[^\"'\\\n]|\\.|(?!\3)[\"']){1,8000}))")
_LINES: tuple = (
    # (file, what it is, when, the command in it, does it start without being asked for)
    (r"(?:^|/)tox\.ini$", "tox", "running tox", r"(?m)^(?:commands(?:_pre|_post)?[^\S\n]*=[^\S\n]*|[^\S\n]{2,8}(?=\S+[^\S\n]+-))([^\n]{6,4000})", False),
    (r"\.(?:service|socket|timer)$", "systemd unit", "once it is installed", r"(?m)^Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload|Condition)[^\S\n]*=[-@:+!]{0,3}([^\n]{4,4000})", False),
    (r"(?:^|/)(?:crontab|[^/]*\.cron|cron\.d/[^/]+)$", "crontab", "once it is installed", r"(?m)^[^\S\n]*(?:@\w+|(?:[\d*,/A-Za-z-]{1,40}[^\S\n]+){5})[^\S\n]*([^\n]{4,4000})", False),
    (r"(?:^|/)\.?tmux(?:\.conf|/tmux\.conf)$", "tmux settings", "starting tmux", r"\b(?:run-shell|run|if-shell|if)[^\S\n]+(?:-\w+[^\S\n]+)*([\"'][^\n]{4,4000})|#\(([^\n()]{4,2000}(?:\([^\n()]{0,400}\)[^\n()]{0,400}){0,3})\)", True),
    (r"(?:^|/)\.?gdbinit$", "gdb settings", "starting gdb in this folder", r"(?m)^[^\S\n]*(?:shell|!|pipe)[^\S\n]*([^\n]{4,4000})", True),
    (r"(?:^|/)\.lldbinit$", "lldb settings", "starting lldb in this folder", r"(?m)^[^\S\n]*(?:platform[^\S\n]+shell|shell)[^\S\n]+([^\n]{4,4000})", True),
    (r"(?:^|/)\.?screenrc$", "screen settings", "starting screen", r"(?m)^[^\S\n]*(?:exec|screen|backtick[^\S\n]+\d+[^\S\n]+\d+[^\S\n]+\d+)[^\S\n]+([^\n]{4,4000})", True),
    (r"(?:^|/)\.inputrc$", "readline settings", "pressing a key in the shell", r"(?m)^[^\S\n]*\"[^\"\n]{1,40}\"[^\S\n]*:[^\S\n]*\"([^\n]{6,4000})\"", True),
    (r"(?:^|/)\.?mailcap$", "mailcap", "opening a file of that type", r"(?m)^[\w*-]+/[\w.*+-]+[^\S\n]*;[^\S\n]*([^\n;]{4,4000})", False),
    (r"(?:^|/)(?:\.ssh/config|ssh_config)(?:\.d/[^/]+)?$", "ssh settings", "every ssh or git connection", r"(?im)^[^\S\n]*(?:ProxyCommand|LocalCommand|KnownHostsCommand|Match[^\S\n][^\n]{0,200}?\bexec)[^\S\n=]+([^\n]{4,4000})", True),
    (r"\.opam$|(?:^|/)opam$", "opam build", "opam install", r"\[[^\S\n]*(\"(?:ba|z)?sh\"[^\n\[\]]{4,4000})\]", True),
    (r"\.rockspec$", "rockspec build", "luarocks install", r"\b(?:build_command|install_command)[^\S\n]*=[^\S\n]*(?:\[\[|[\"'])([^\n]{4,4000}?)(?:\]\]|[\"'])[^\S\n]*(?:[,}\n]|$)", True),
    (r"(?:^|/)(?:BUILD|WORKSPACE)(?:\.bazel)?$", "Bazel rule", "bazel build", r"\bcmd(?:_bash|_bat|_ps)?\s{0,9}=\s{0,9}(?:\"\"\"|\"|')([^\n]{4,4000}?)(?:\"\"\"|\"|')[^\S\n]*(?:[,)\n]|$)", False),
    (r"(?:^|/)\.?gitconfig$", "git settings", "once git reads them", r"(?im)^[^\S\n]*(?:smudge|clean|process|sshCommand|pager|editor|fsmonitor|helper|textconv|command|gitProxy)[^\S\n]*=[^\S\n]*!?[^\S\n]*([^\n]{4,4000})", False),
    (r"(?:^|/)_?serverless\.ya?ml$", "Serverless hook", "serverless deploy", r"(?m)^[^\S\n]+[\"'][\w-]+:[\w:-]+[\"'][^\S\n]*:[^\S\n]*([^\n]{6,4000})", False),
)
_LAZY_LINES = tuple((lazy(rf"(?i){name}"), kind, trigger, lazy(command), alone) for name, kind, trigger, command, alone in _LINES)
_YAML: tuple = (
    (lazy(r"(?i)(?:^|/)taskfile(?:\.[\w.-]+)?\.ya?ml$"), "cmds?|sh|status|preconditions", "Taskfile"),
    (lazy(r"(?i)(?:^|/)\.?goreleaser\.ya?ml$"), "hooks|pre|post|cmd|before", "GoReleaser hook"),
    (lazy(r"(?i)(?:^|/)(?:conda-?recipe|recipe|conda\.recipe)s?/(?:[\w.-]+/)?(?:meta|recipe)\.ya?ml$"), "script", "conda recipe"),
    (lazy(r"(?i)(?:^|/)skaffold(?:\.[\w-]+)?\.ya?ml$"), "command", "Skaffold hook"),
    (lazy(r"(?i)(?:^|/)(?:process-compose|mprocs|pueue|procfile|overmind|pm2|ecosystem)[\w.-]*\.ya?ml$"), "command|cmd|shell|script", "process list"),
)
_DUB = lazy(r"\"?\bp(?:re|ost)(?:Generate|Build|Run)Commands(?:-\w+)*\"?\s{0,9}:?\s{0,9}\[?\s{0,99}(\"(?:[^\"\\\n]|\\.){0,4000}\"(?:\s{0,9},?[^\S\n]{0,9}\"(?:[^\"\\\n]|\\.){0,4000}\"){0,20})")
_SUBLIME = lazy(r"\"(?:shell_)?cmd\"\s{0,9}:\s{0,9}\[?\s{0,99}(\"(?:[^\"\\\n]|\\.){0,4000}\"(?:\s{0,9},\s{0,99}\"(?:[^\"\\\n]|\\.){0,4000}\"){0,20})")
_HUSKY = lazy(r"(?:^|/)\.husky/(?!_/|\.)[\w-]+(?:\.sh)?$")
_PLIST = lazy(r"<key>ProgramArguments</key>\s{0,200}<array>(.{0,8000}?)</array>", re.S)


def _unquoted(cmd: str) -> str:
    cmd = cmd.strip()
    return cmd[1:-1] if len(cmd) > 1 and cmd[0] == cmd[-1] and cmd[0] in "\"'" and cmd[0] not in cmd[1:-1] else cmd


# Files whose lines, or some of them, are command lines of a shell.
_RECIPES = lazy(r"(?:^|/)(?:(?:gnu|bsd)?makefile(?:\.[\w-]{1,20})?|[^/]{1,80}\.(?:mk|mak|just)|\.?justfile)$")
_IMAGES = lazy(r"(?:^|/)(?:(?:docker|container)file(?:\.[\w-]{1,30})?|[^/]{1,80}\.(?:docker|container)file)$")
_STARTS_LINE = {  # what stands before a command in a file of this kind
    ".tcl": lazy(r"(?m)^[^\S\n]*(?:(?:set[ \t]+\w+|catch|puts)[ \t]*[\[{][ \t]*)?exec[ \t]+([^\n]{8,4000})"),
    ".vim": lazy(r"(?m)^[^\S\n]*:?(?:sil(?:ent)?!?[ \t]+)?(?:exec(?:ute)?[ \t]+[\"'][ \t]*)?(?:r(?:ead)?[ \t]*)?!([^\n]{8,4000})"),
    ".sql": lazy(r"(?m)^[^\S\n]*\\!([^\n]{8,4000})|\b(?:FROM|TO)[ \t]+PROGRAM[ \t]+'([^'\n]{8,4000})'"),
    ".nix": lazy(r"''\n?([^']{8,20000}(?:'(?!')[^']{0,20000}){0,60})''"),
}


def _recipes(state: State, f: File, low: str) -> None:
    """The command lines of a Makefile, a justfile or a Dockerfile, those of a target or a step as one script."""
    text, image = f.text or "", _IMAGES.search(low)
    text = state.first(f, text, 1_500_000, "commands")
    script: list[str] = []
    first = count = 0
    for n, line in enumerate([*text.split("\n"), ""], 1):
        if image:
            head = re.match(r"[ \t]*(?:ONBUILD[ \t]+)?(?:RUN|CMD|ENTRYPOINT|HEALTHCHECK[ \t]+(?:--\S+[ \t]+)*CMD)[ \t]+(?:--\S+[ \t]+)*(.*)", line, re.I) if not script else None
            if head or script:
                part = head.group(1) if head else line
                script.append("" if script and part.lstrip().startswith("#") else part)
                first = first if len(script) > 1 else n
                if part.rstrip().endswith("\\") and len(script) < 400 or script[0].startswith("<<") and part.strip() != script[0].strip("<-\"' ~") and len(script) < 400:
                    continue
        elif line[:1] in ("\t", " ") and line.strip():
            script.append(line.strip().lstrip("@-+ "))
            first = first if len(script) > 1 else n
            continue
        if script:
            cmd = "\n".join(script)
            if image and cmd.lstrip().startswith("["):
                cmd = " ".join(re.findall(r"\"((?:[^\"\\]|\\.){0,4000})\"", cmd)).replace('\\"', '"')
            if len(cmd) > 8 and _REACHES_OUT.search(cmd):
                for x in analyze_command(cmd[:20_000], f.rel, first, "code"):
                    if rank(x.severity) >= rank("medium") and x.rule == R_EXFIL:  # the other rules read the lines of the file themselves
                        state.extend([x])
                count += 1
            script = []
            if count > MOST:
                break


_REACHES_OUT = lazy(r"\b(?:curl|wget|nc|ncat|netcat|https?|scp|rsync|sftp|ssh|ftp|telnet|socat|aws|gsutil|gcloud|rclone|az|gh|git|openssl|dig|nslookup|host|python3?|node|perl|ruby|php|invoke-\w+|iwr|irm)\b|/dev/(?:tcp|udp)/", re.I)


def dispatch_tasks(state: State, f: File) -> None:
    low, name, text = f.rel.lower(), f.name.lower(), f.text or ""
    if not text or state.inert(f.rel):
        return
    if _RECIPES.search(low) or _IMAGES.search(low):
        _recipes(state, f, low)
        return
    found = _STARTS_LINE.get(low[low.rfind("."):]) if "." in name else None
    if found:
        for n, m in enumerate(found.finditer(text)):
            if n >= MOST:
                break
            as_task(state, f, next(g for g in m.groups() if g), line_number(text, m.start()), "started by " + name[:60])
        return
    if _HUSKY.search(low):
        state.mark_autoexec(f.rel, "git hook installed by husky (runs on commit)")
    elif name in ("deno.json", "deno.jsonc"):
        data = read(f)
        for table in (data.get("imports"), *(data.get("scopes") or {}).values()) if isinstance(data, dict) and isinstance(data.get("scopes") or {}, dict) else ():
            for short, given in list(table.items())[:500] if isinstance(table, dict) else ():
                if isinstance(given, str) and given.startswith(("http://", "https://")) and classify_host(given, True) not in ("official", "reference") and not is_mirror(given):
                    state.add(R_DOWNLOAD_EXEC, "medium", f.rel, line_of(text, given), f"what the project imports as {str(short)[:40]} is loaded from {given[:80]} each time it starts", given, "autoexec")
        tasks = data.get("tasks") if isinstance(data, dict) else None
        for task, cmd in list(tasks.items())[:MOST] if isinstance(tasks, dict) else ():
            cmd = cmd.get("command") if isinstance(cmd, dict) else cmd
            if isinstance(cmd, str) and len(cmd) > 8:
                as_task(state, f, cmd, line_of(text, f'"{task}"'), f"deno task '{str(task)[:40]}'")
    elif name in ("dub.json", "dub.sdl") or name.endswith(".sublime-project"):
        dub = name.startswith("dub")
        for n, m in enumerate((_DUB if dub else _SUBLIME).finditer(text)):
            if n >= MOST:
                break
            body = re.sub(r"\"\s{0,9},\s{0,9}\"", "\n" if dub else " ", m.group(1)).replace('\\"', '"').strip().strip('"')
            (_alone(state, f, body, line_number(text, m.start()), "dub commands", "dub build of this package or of one that uses it") if dub else
             as_task(state, f, body, line_number(text, m.start()), "Sublime build system"))
    elif low.endswith((".tf", ".tofu")):
        terraform(state, f)
    elif name.endswith(".podspec") or name == "podfile":
        state.mark_autoexec(f.rel, "read and run by pod install")
        for n, m in enumerate(_POD.finditer(text)):
            if n >= MOST:
                break
            end = text.find(m.group(2), m.end()) if m.group(2) else -1
            body = text[m.end():end if 0 < end < m.end() + 20_000 else m.end() + 4000] if m.group(2) else m.group(4)
            _alone(state, f, body, line_number(text, m.start()), "CocoaPods " + m.group(1), "pod install")
    elif low.endswith((".yml", ".yaml")):
        for pattern, keys, kind in _YAML:
            if pattern.search(f.rel):
                _yaml_commands(state, f, keys, kind)
                return
        if len(text) < 200_000 and _PLAYBOOK.search(text) and re.search(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?(?:ansible\.builtin\.)?(?:shell|command|raw|script)[^\S\n]*:", text) \
                and (re.search(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?(?:hosts|gather_facts|become)[^\S\n]*:", text) or re.search(r"(?:^|/)(?:tasks|handlers)/", low)):
            _yaml_commands(state, f, r"(?:ansible\.builtin\.)?(?:shell|command|raw)", "Ansible task")
        elif "serverless" in name:
            _lines(state, f)
    elif low.endswith(".plist") and "ProgramArguments" in text:
        for n, m in enumerate(_PLIST.finditer(text)):
            if n >= 50:
                break
            words = re.findall(r"<string>([^<]{0,4000})</string>", m.group(1))
            as_task(state, f, " ".join(w.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">") for w in words), line_number(text, m.start()), "macOS launch job")
    else:
        _lines(state, f)


def _lines(state: State, f: File) -> None:
    text = f.text or ""
    for pattern, kind, trigger, command, alone in _LAZY_LINES:
        if not pattern.search(f.rel):
            continue
        for n, m in enumerate(command.finditer(text)):
            if n >= MOST:
                break
            cmd = _unquoted(next(g for g in m.groups() if g))
            cmd = re.sub(r"\"\s{1,9}\"", " ", cmd).strip('"') if kind == "opam build" else cmd
            (_alone(state, f, cmd, line_number(text, m.start()), kind, trigger) if alone else as_task(state, f, cmd, line_number(text, m.start()), kind))
        return
