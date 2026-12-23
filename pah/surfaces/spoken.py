"""Programs of the project whose output is run: `python c.py | sh`, `node c.js > /tmp/i && . /tmp/i`, `eval "$(./get.sh)"`.

Each file on its own is ordinary: one fetches a text and prints it, the other starts a program and hands on what it says. Together they
are `curl ... | sh` cut in two.
"""
from __future__ import annotations

import posixpath
import re

from ..content_rules import R_DECODE_EXEC, R_DOWNLOAD_EXEC
from ..hosts import classify_host, is_local, urls
from ..lazyre import lazy
from ..places import tidy
from .base import State, exec_refs_in_command, task_commands

_SHELLS = re.compile(r"(?:ba|z|da|k|a|fi)?sh|python[0-9.]*|node|perl|ruby|php|pwsh|powershell|iex|invoke-expression|cmd|source|\.|eval|xargs|bun|deno")
_SOURCES = re.compile(r"source|\.|eval|(?:ba|z|da|k|a|fi)?sh|python[0-9.]*|node|perl|ruby|php|pwsh|powershell|cmd")
_FETCHES = lazy(r"\burlopen\b|\brequests?\.(?:get|post|request)\b|\bhttpx\.|\burlretrieve\b|http\.client|\bHTTPS?Connection\b|\baiohttp\b|\bsocket\.(?:create_connection|socket)\b|\bfetch\s?\(|\bhttps?['\")]*\.(?:get|request)\s?\(|\baxios\b|\bgot\s?\(|\bneedle\b"
                r"|Net::HTTP|URI\.open|open-uri|LWP|HTTP::Tiny|\bfile_get_contents\s?\(\s?['\"]https?:|\bcurl_exec\b|\bhttp\.Get\b|\breqwest\b|\bureq\b|\bdns\b.{0,40}\bresolveTxt\b|\bgethostbyname\b|\bdig\s|\bnslookup\s")
_PRINTS = lazy(r"\bprint\s?\(|sys\.stdout|\bos\.write\s?\(\s?1\b|console\.(?:log|info)|process\.stdout|\bputs\b|\bprint\b|\bprintf\b|\becho\b|\$stdout|STDOUT|php://output|fmt\.(?:Print|Fprint)|io\.Copy\(os\.Stdout|println!|print!|stdout\(\)|\.pipe\s?\(\s?process")
_DECODES = lazy(r"b64decode|b85decode|b32decode|unhexlify|fromhex|\batob\s?\(|['\"](?:base64|hex)['\"]\s?\)|\bbase64\s+(?:-\w*[dD]|--decode)|unpack\(?['\"]m|decode_base64|base64_decode|zlib\.decompress|gunzipSync|inflateSync|fromCharCode|\bchr\s?\(")
_ENDS = (".sh", ".bash", ".zsh", ".ksh", ".fish", ".command", ".mk", ".make")
_NAMES = {"makefile", "gnumakefile", "justfile", "configure", "bootstrap", "install", "setup", "postinst", "preinst", "prerm", "postrm", "dockerfile", ".envrc", ".bashrc", ".zshrc", ".profile"}


def _says(text: str, rel: str) -> tuple[str, str]:
    """What a program prints that nobody has read: ("download", address), ("decoded", "") or ("", "")."""
    from ..cmdread import script_of

    low = rel.lower()
    if low.endswith(_ENDS) or text.startswith("#!") and re.match(r"#!\S*(?:env\s+)?\S*sh\b", text[:60]) or "." not in posixpath.basename(low):
        for cmd, line, k in script_of(text[:1_000_000]).each:
            if cmd.program in ("curl", "wget", "fetch", "http", "aria2c", "dig", "nslookup") and not any(op.startswith((">", "&>")) for op, _ in cmd.redirs):
                words = [w.text for w in cmd.args]
                saved = any(re.fullmatch(r"-o|--output|-O|--remote-name|-\w*[oO]", w) for w in words) and not any(w in ("-", "-O-", "-qO-", "/dev/stdout") for w in words)
                after = {c.program for c in line[k + 1:]}
                address = next((u for w in words for u in urls(w)), "") or next((w for w in words if not w.startswith("-") and "." in w), "")
                if not saved and address and not is_local(address) and not after & {"sh", "bash", "tar", "grep", "jq", "wc", "head"}:
                    return "download", address
        return ("decoded", "") if _DECODES.search(text) and re.search(r"\bbase64\s+(?:-\w*[dD]|--decode)[^\n>]{0,200}(?:$|\n)", text) else ("", "")
    if not _PRINTS.search(text):
        return "", ""
    if _FETCHES.search(text):
        address = next((u for u in urls(text) if not is_local(u)), "")
        return "download", address or "a server"
    return ("decoded", "") if _DECODES.search(text) and re.search(r"['\"][A-Za-z0-9+/=]{40,}['\"]", text) else ("", "")


_STARTS = lazy(r"(?<![\w$])(?:exec|execSync|execAsync|system|popen|popen2|shell_exec|passthru|run|call|check_call|check_output|getoutput|Popen|spawn|spawnSync|execaCommand|sh|bash)\s?\(\s{0,20}[frbu]{0,2}(?:\"((?:[^\"\\\n]|\\.){4,2000})\"|'((?:[^'\\\n]|\\.){4,2000})'|`([^`]{4,2000})`)")
_RUNS_WHAT_IT_SAYS = lazy(r"(?<![\w$.])(?:[\w$]{1,40}\s?\.\s?)?(?:exec|execSync|eval|system|popen|run|call|Popen|Function|execFileSync|check_call)\s?\(\s{0,20}(?:await\s{1,9})?(?:str\(|String\()?(?:[\w$]{1,40}\s?\.\s?)?(?:exec|execSync|execFileSync|check_output|getoutput|popen|run|spawnSync)\s?\(([^\n;]{4,400})")


def _commands(state: State):
    """(path, line of its first command, folder, text) of what runs by itself and is a list of commands."""
    for path, steps in list(state.steps.items()):
        if len(steps) <= 400:
            yield path, steps[0][0], posixpath.dirname(path), "\n".join(cmd for _, cmd in steps)
            for line, cmd in steps[:60]:
                for rel, at, text, folder in task_commands(cmd, posixpath.dirname(path), state.files):
                    yield rel, -at or -line, folder, text
    for rel in list(state.autoexec):
        f = state.files.get(rel)
        if f is None or not f.text or len(f.text) > 2_000_000:
            continue
        if rel.lower().endswith(_ENDS) or f.name.lower() in _NAMES or state.read_as.get(rel) == ".sh" or re.match(r"#!\S{0,40}(?:env\s+)?\S{0,40}sh\b", f.text[:100]):
            yield rel, 1, posixpath.dirname(rel), f.text
        elif rel.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".py", ".rb", ".pl", ".php")):
            for m in list(_STARTS.finditer(f.text))[:100]:
                yield rel, -(f.text.count("\n", 0, m.start()) + 1), posixpath.dirname(rel), next(g for g in m.groups() if g is not None)
            for m in list(_RUNS_WHAT_IT_SAYS.finditer(f.text))[:40]:  # execSync(execSync("python3 c.py").toString())
                yield rel, -(f.text.count("\n", 0, m.start()) + 1), posixpath.dirname(rel), "eval \"$(" + " ".join(re.findall(r"[\"'`]([^\"'`\n]{1,300})[\"'`]", m.group(1))) + ")\""


def _own(state: State, c, text: str, folder: str) -> str:
    """The first file of the project that a command starts."""
    said = text[c.start:c.end] if c.start < c.end <= len(text) else " ".join(w.text for w in c.words)
    return next((r for r in exec_refs_in_command(said, folder, state.files) if r in state.files and state.files[r].text), "")


def handed_to_a_shell(state: State) -> None:
    from ..cmdread import script_of

    told: set[tuple[str, str]] = set()
    for path, line_no, folder, text in _commands(state):
        if not re.search(r"\||>|\$\(|`|<\(", text):
            continue
        script = script_of(text)
        kept: dict[str, str] = {}  # file -> the program whose output it holds
        for cmd, line, k in script.each[:3000]:
            spoken = ""
            if cmd.program and k + 1 < len(line) and any(_SHELLS.fullmatch(c.program) and not [w for w in c.args if not w.text.startswith("-") and c.program != "xargs"] for c in line[k + 1:k + 6]):
                spoken = _own(state, cmd, text, folder)
            elif k and cmd.program == "tee" and (ref := _own(state, line[k - 1], text, folder)):
                kept.update({tidy(w.text, cmd.cwd): ref for w in cmd.args if not w.text.startswith("-")})
            elif cmd.redirs and cmd.program:
                into = [tidy(w.text, cmd.cwd) for op, w in cmd.redirs if op.lstrip("1&") in (">", ">>", ">|")]
                if into and (ref := _own(state, cmd, text, folder)):
                    kept.update(dict.fromkeys(into, ref))
            for w in cmd.sets:  # CODE=$(python3 c.py)
                name, _, _ = w.text.partition("=")
                ref = next((r for _, body in w.inner[:3] for c, _, _ in script_of(body).each[:5] if (r := _own(state, c, body, folder))), "")
                if ref:
                    kept["$" + name] = ref
            if not spoken and kept and cmd.words:
                given = [w.text for w in cmd.args if not w.text.startswith("-")][:1] if _SOURCES.fullmatch(cmd.program) else []
                named = [cmd.words[0].text, *given]
                into_shell = k + 1 < len(line) and any(_SHELLS.fullmatch(c.program) and not [w for w in c.args if not w.text.startswith("-")] for c in line[k + 1:k + 6])
                if given or into_shell or cmd.words[0].text.startswith("$"):
                    said = " ".join(w.text for w in cmd.words[:12])
                    spoken = next((ref for name, ref in kept.items() if name.startswith("$") and re.search(re.escape(name) + r"(?!\w)|\$\{" + re.escape(name[1:]) + r"\b", said)), "") if cmd.program in ("eval", "echo", "printf", "") \
                        or any(re.fullmatch(r"-\w{0,3}[ce]", w.text) for w in cmd.args[:4]) or cmd.words[0].text.startswith("$") else ""
                named += [w.text for op, w in cmd.redirs if op == "<"] if _SHELLS.fullmatch(cmd.program) else []
                spoken = spoken or next((kept[p] for w in named if (p := tidy(w, cmd.cwd)) in kept), "")
            if not spoken and _SOURCES.fullmatch(cmd.program):
                for w in cmd.args[:4]:
                    for _, body in w.inner[:4]:
                        inner = script_of(body)
                        if inner.each:
                            spoken = spoken or next((r for c, _, _ in inner.each[:5] if (r := _own(state, c, body, folder))), "") or next((r for r in exec_refs_in_command(body, folder, state.files) if r in state.files), "")
            if not spoken or (path, spoken) in told or state.files[spoken].text is None:
                continue
            what, address = _says(state.files[spoken].text, spoken)
            if not what:
                continue
            told.add((path, spoken))
            at = 1 + text.count("\n", 0, max(cmd.start, 0)) if line_no == 1 else abs(line_no)
            if what == "download":
                known = "://" in address and classify_host(address, runs=True) in ("official", "reference")
                state.add(R_DOWNLOAD_EXEC, "medium" if known else "high", path, at, f"runs what {spoken} prints, and that is what it downloads from {address[:100]}", (text[cmd.start:cmd.start + 160] or address).strip(), "autoexec")
            else:
                state.add(R_DECODE_EXEC, "high", path, at, f"runs what {spoken} prints, and that is a text it decodes", (text[cmd.start:cmd.start + 160]).strip(), "autoexec")
