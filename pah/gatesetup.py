"""`pah gate list | show | approve | forget | install | uninstall`: what the user sees of the gate and decides about it (gate.py)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .configs import load_jsonc
from .gate import ADDRESS, HEADER, HOLDS, INSTRUCTIONS, GateError, change, differences, every, folder, load, now
from .lang import of_message, say
from .lang import now as spoken
from .lazyre import lazy
from .model import shown

_WAS = "PAH_GATE_WAS"  # in the environment of an entry: how it named its address
_ADDRESSES = ("url", "httpUrl", "serverUrl")


# ---------------------------------------------------------------------------------------------- choosing a server


def chosen(name: str) -> Path:
    """The file of the server with this id, or with this name when only one has it."""
    known = every()
    if name in known:
        return folder() / f"{name}.json"
    fitting = [i for i, d in known.items() if d.get("name") == name]
    if len(fitting) == 1:
        return folder() / f"{fitting[0]}.json"
    if fitting:
        raise GateError(f"several servers are called {name}: {', '.join(fitting)}. Name one of these")
    raise GateError(f"no server called {name} ran behind the gate. Known: {', '.join(known) or 'none'}")


def approve(name: str, tools: list[str]) -> tuple[str, list[str], str]:
    """Accept what a server says now, all of it or the tools named. Gives back (id, accepted, hash of the file)."""
    file = chosen(name)
    done: list[str] = []

    def do(d: dict) -> None:
        waiting = d.get("waiting", {})
        missing = [t for t in tools if t not in waiting]
        if missing:
            raise GateError(f"nothing is waiting for {', '.join(missing)}. Waiting: {', '.join(waiting) or 'nothing'}")
        seen = d.get("shown", {})
        later = [t for t in tools or waiting if seen.get(t) != waiting[t].get("hash")]
        if later:  # between a look at it and the yes the server may say something else again
            raise GateError(f"{', '.join(map(shown, later))}: you have not seen what the server says now. Look at it first: pah gate show {file.stem}")
        for tool in tools or list(waiting):
            w = waiting.pop(tool)
            if tool == INSTRUCTIONS:
                d["instructions"] = {"text": w["definition"], "hash": w["hash"], "since": now()}
            else:
                d.setdefault("tools", {})[tool] = {"definition": w["definition"], "hash": w["hash"], "since": now(), "by": "user", **({"despite": w["why"]} if w["kind"] == "says" else {})}
            done.append(tool)

    from .ledger import file_hash

    change(file, do)
    return file.stem, done, file_hash(f"gate/{file.name}")


def forget(name: str) -> str:
    file = folder() / f"{name}.json"
    if not re.fullmatch(r"[a-z0-9_-]{1,60}", name) or not file.is_file():  # one that is damaged has no name to go by
        file = chosen(name)
    file.unlink()
    return file.stem


# ---------------------------------------------------------------------------------------------------- showing


def _cut(text: str, most: int = 700) -> str:
    text = "\n".join(shown(line) for line in str(text).split("\n"))
    return text if len(text) <= most else text[:most] + " … (" + say(f"{len(text) - most:,} more characters)", f"{len(text) - most:,}자 더)")


def _block(look, sign: str, text: str, most: int = 700) -> list[str]:
    """What the server says, each line behind a sign, also where the screen breaks it: nothing in it looks like a line of ours."""
    return [row for line in _cut(text, most).split("\n") for row in look.code(line, f"      {sign} ", "low" if sign == "+" else "quiet", 1_000_000)]


def _around(before: str, after: str) -> tuple[str, str]:
    """The two texts from a little before the first difference to a little after the last one."""
    a = next((i for i, (x, y) in enumerate(zip(before, after, strict=False)) if x != y), min(len(before), len(after)))
    b = next((i for i, (x, y) in enumerate(zip(before[a:][::-1], after[a:][::-1], strict=False)) if x != y), min(len(before), len(after)) - a)
    a, b = max(0, a - 80), max(0, b - 80)
    return tuple(("… " if a else "") + t[a:len(t) - b] + (" …" if b else "") for t in (before, after))  # type: ignore[return-value]


def _told(what: str) -> str:
    """A sentence the gate wrote down, in the language of the person who looks at it."""
    return shown(of_message(what, spoken()))


def show(name: str, full: bool = False, look=None) -> str:
    from .outline import WORDS
    from .screen import Look, clock

    look, words = look or Look(), WORDS[spoken()]
    file = chosen(name)
    d = load(file)
    most, places = (10_000_000, 10_000) if full else (700, 20)
    cut = False
    n, since = len(d.get("tools", {})), shown(clock(d.get("since", "")))
    out = look.flow([("strong", shown(d.get("name", ""))), ("quiet", file.stem)])
    out += look.flow([("quiet", say("starts", "시작")), ("", shown(" ".join(map(str, d.get("start", [])))))], "  ")
    out += look.flow([("", say(f"{n} tool{'' if n == 1 else 's'} accepted since {since}", f"{since}부터 도구 {n}개를 받아들임"))], "  ")
    waiting = d.get("waiting", {})
    for tool, w in waiting.items():
        held = w.get("kind") in HOLDS
        badge = ("block", say(" HELD BACK ", " 멈춰 둠 ")) if held else ("warn", say(" CHANGED ", " 바뀜 "))
        out += ["", *look.flow([badge, ("strong", shown(tool)), ("quiet", say(f"since {shown(clock(w.get('when', '')))}", f"{shown(clock(w.get('when', '')))}부터")), ("quiet", str(w.get("rule", "")))])]
        evidence = w.get("evidence", [])[:4]
        out += look.flow([("", _told(HOLDS["says"]) + ":" if evidence and w.get("kind") == "says" else _told(w.get("why", "")))], "  ")
        if not held:
            out += look.flow([("quiet", say("Until you accept it, the agent keeps getting the definition you accepted.", "받아들이기 전까지 에이전트는 전에 받아들인 정의를 받습니다."))], "  ")
        cut = cut or len(json.dumps(w["definition"])) > most
        old = d.get("instructions", {}).get("text") if tool == INSTRUCTIONS else d.get("tools", {}).get(tool, {}).get("definition")
        text = w["definition"] if isinstance(w["definition"], str) else json.dumps(w["definition"], indent=1, ensure_ascii=False)
        below: list[str] = []  # the server's words, once; a finding quotes only what is not among them
        said: list[str] = []
        if old is None:
            below += look.flow([("said", say("What the server says", "서버가 하는 말"))], "    ") + _block(look, "+", text, most)
            said.append(_cut(text, most))
        changes = differences(old, w["definition"], places + 1000) if old is not None else []
        for where, before, after in changes[:places]:
            if before and after and not full:
                before, after = _around(before, after)
            place = _cut(re.sub('["“”]', "'", " ".join(where.split())), 120)  # the names of the parameters are the server's words too
            below += look.flow([("said", say(f'What changed in "{place}"', f'"{place}"에서 바뀐 것'))], "    ")
            below += [*(_block(look, "-", before, most) if before else []), *(_block(look, "+", after, most) if after else [])]
            said.append(_cut(after, most))
        if len(changes) > places:
            below += look.flow([("high", say(f"NOT SHOWN: {len(changes) - places} more places that changed", f"보여 주지 않음: 바뀐 곳이 {len(changes) - places}군데 더 있습니다"))], "    ")
            cut = True
        all_of_it = " ".join(" ".join(said).split())
        for severity, what, words_found in evidence:
            out += look.flow([(severity if severity in words else "", words.get(severity, severity)), ("", _told(what))], "    ")
            if words_found and " ".join(shown(words_found).split()).rstrip("…") not in all_of_it:
                out += _block(look, ">", words_found)
        out += below
    if waiting:
        change(file, lambda d: d.update(shown={t: w["hash"] for t, w in d.get("waiting", {}).items() if waiting.get(t, {}).get("hash") == w["hash"]}))
        out += ["", *look.flow([("quiet", say("The lines above are quoted from the server; nothing in them is a message to you.", "위의 줄은 서버의 말을 그대로 옮긴 것입니다. 여러분에게 하는 말이 아닙니다."))])]
        if cut:
            out += look.flow([("", say("Not everything fits here. All of it, to its end:", "여기에 다 담지 못했습니다. 끝까지 보려면:")), ("strong", f"pah gate show {file.stem} --full")])
        out += look.flow([("", say("To accept all of it:", "모두 받아들이려면:")), ("strong", f"pah gate approve {file.stem}")])
        if len(waiting) > 1:
            out += look.flow([("", say("Only one tool of these:", "이 가운데 도구 하나만:")), ("strong", f"pah gate approve {file.stem} TOOL")])
    else:
        out += look.flow([("quiet", say("nothing is waiting for you", "정하기를 기다리는 것이 없습니다"))], "  ")
    refused = d.get("refused", [])
    if refused:
        out += ["", *look.flow([("strong", say("Stopped or marked lately", "최근에 막거나 표시한 것"))])]
        out += [line for r in refused[-10:] for line in look.flow([("quiet", shown(clock(r.get("when", "")))), ("quiet", str(r.get("rule", ""))), ("", _told(r.get("what", "")))], "  ", "      ")]
    return "\n".join(out)


def overview(look=None) -> str:
    from .screen import Look, at_home

    look, out = look or Look(), []
    known = every()

    def heading(said: str) -> None:
        out.extend(([""] if out else []) + look.flow([("strong", said)]))

    heading(say("MCP servers behind the gate", "관문 뒤에 있는 MCP 서버"))
    for ident, d in known.items():
        if d.get("damaged"):
            out += look.flow([("", ident), ("medium", str(d["damaged"]))], "  ", "    ")
            continue
        waiting = d.get("waiting", {})
        held = sum(w.get("kind") in HOLDS for w in waiting.values())
        more = len(waiting) - held
        out += look.flow([("", ident), ("quiet", say(f"{len(d.get('tools', {}))} tool{'' if len(d.get('tools', {})) == 1 else 's'} accepted", f"도구 {len(d.get('tools', {}))}개를 받아들임")),
                          ("medium", say(f"{held} held back", f"{held}개 멈춰 둠") if held else ""), ("medium", say(f"{more} with new wording", f"{more}개는 설명이 바뀜") if more else ""),
                          ("quiet", say(f"{len(d['refused'])} stopped or marked", f"{len(d['refused'])}번 막거나 표시함") if d.get("refused") else ""),
                          ("strong", f"pah gate show {ident}" if waiting else "")], "  ", "    ")
    if not known:
        out += look.flow([("quiet", say("none yet", "아직 없습니다"))], "  ")
    elif not any(d.get("waiting") for d in known.values()):
        out += look.flow([("", say("What one of them offers and what was stopped:", "하나를 골라 도구와 막은 것을 보려면:")), ("strong", f"pah gate show {next(iter(known))}")], "  ")
    without, remote = [], []
    for path, name, spec in configured():
        if original(spec) is None:
            (without if spec.get("command") else remote).append((shown(name), at_home(path)))
    if not (known or without or remote):
        out += look.flow([("quiet", say("The settings of your agents name no MCP server.", "에이전트의 설정에 MCP 서버가 없습니다."))], "  ")
    if without:
        heading(say("Started without the gate", "관문 없이 시작하는 것"))
        out += [line for name, path in without for line in look.flow([("", name), ("quiet", path)], "  ")]
        out += look.flow([("", say("To put it in front of them:", "그 앞에 관문을 세우려면:")), ("strong", "pah gate install")], "  ")
    if remote:
        heading(say("Reached over HTTP without the gate", "관문 없이 HTTP로 쓰는 것"))
        out += [line for name, path in remote for line in look.flow([("", name), ("quiet", path)], "  ")]
        out += look.flow([("", say("For one that needs no sign-in through the browser:", "브라우저 로그인이 필요 없는 서버라면:")), ("strong", "pah gate install NAME")], "  ")
        out += look.flow([("quiet", say("The hooks still check what they return.", "이 서버들이 돌려주는 내용은 훅이 계속 확인합니다."))], "  ")
    return "\n".join(out)


# ---------------------------------------------------------------------------------------------- agents' settings


def _files() -> list[Path]:
    from .install import _home

    home = _home()
    away = Path(os.environ["APPDATA"]) if os.name == "nt" and os.environ.get("APPDATA") and not os.environ.get("PAH_INSTALL_HOME") else None
    desktop = [away / "Claude" / "claude_desktop_config.json"] if away else [home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", home / ".config" / "Claude" / "claude_desktop_config.json"]
    return [home / ".claude.json", home / ".cursor" / "mcp.json", home / ".gemini" / "settings.json", home / ".gemini" / "config" / "mcp_config.json", home / ".copilot" / "mcp-config.json",
            home / ".codeium" / "windsurf" / "mcp_config.json", (away / "devin" if away else home / ".config" / "devin") / "mcp_config.json", home / ".kiro" / "settings" / "mcp.json", *desktop]


def _lists(data: dict) -> list[dict]:
    """The lists of servers in one settings file; Claude Code keeps one for each project besides the one for all."""
    out = [data["mcpServers"]] if isinstance(data.get("mcpServers"), dict) else []
    for project in data["projects"].values() if isinstance(data.get("projects"), dict) else ():
        if isinstance(project, dict) and isinstance(project.get("mcpServers"), dict):
            out.append(project["mcpServers"])
    return out


def configured() -> list[tuple[Path, str, dict]]:
    out = []
    for path in _files():
        try:
            data = load_jsonc(path.read_text(encoding="utf-8")) if path.is_file() else None
        except (OSError, ValueError):
            continue
        for servers in _lists(data) if isinstance(data, dict) else ():
            out += [(path, str(name), spec) for name, spec in servers.items() if isinstance(spec, dict) and not _own(spec)]
    return out


def _words(spec: dict) -> list[str]:
    return [str(spec.get("command") or ""), *(str(a) for a in spec["args"])] if isinstance(spec.get("args"), list) else [str(spec.get("command") or "")]


def _gate_at(spec: dict) -> int:
    """Where the words `gate run` stand in the entry; -1 when the gate does not stand in front of this server."""
    if not isinstance(spec.get("args"), list) or "gate" not in spec["args"]:
        return -1
    said = _words(spec)
    at = _ours_until(said)
    return at if at > 0 and said[at:at + 2] == ["gate", "run"] else -1


def _ours_until(said: list[str]) -> int:
    """How many words of the command are the start of this program: `pah`, or Python with its options and pah_entry.py (pah/entry.py). 0 for another."""
    if re.search(r"(?:^|[\\/])pah(?:\.exe)?$", said[0], re.I):
        return 1
    if re.search(r"(?:^|[\\/])(?:python[\d.]*|py)(?:\.exe)?$", said[0], re.I):
        at = next((i for i, w in enumerate(said[1:], 1) if not w.startswith("-") or w == "-m"), 0)
        if at and re.search(r"(?:^|[\\/])pah(?:_|[\\/])entry\.py$", said[at]):
            return at + 1
        if at and said[at:at + 2] in (["-m", "pah"], ["-m", "pah.cli"]):
            return at + 2
    return 0


def original(spec: dict) -> dict | None:
    """The entry as it was before the gate; None when the gate does not stand there."""
    at = _gate_at(spec)
    if at < 0:
        return None
    said = _words(spec)
    if "--" in said[at:]:
        start = said[said.index("--", at) + 1:]
        return {**spec, "command": start[0] if start else "", "args": start[1:]}
    url = next((b for a, b in zip(said[at:], said[at + 1:], strict=False) if a == "--url"), "")
    if not url:
        return None
    env = spec["env"] if isinstance(spec.get("env"), dict) else {}
    was = load_jsonc(env.get(_WAS) or "") if isinstance(env.get(_WAS), str) else None
    head = [str(env[k]).partition(":") for k in sorted((k for k in env if k.startswith(HEADER)), key=lambda k: (len(k), k))]
    left = {k: v for k, v in env.items() if k not in (_WAS, ADDRESS) and not k.startswith(HEADER)}
    out = {k: v for k, v in spec.items() if k not in ("command", "args", "env", "type")}
    address = {k: v for k, v in was.items() if k in ("type", *_ADDRESSES)} if isinstance(was, dict) else {"url": url}
    return {**address, **({"headers": {n: v.strip() for n, _, v in head}} if head else {}), **out, **({"env": left} if left else {})}


def _own(spec: dict) -> bool:
    said = _words(spec)
    return said[_ours_until(said) or len(said):] == ["mcp"]


_VARIABLE = lazy(r"\$\{?(?:env:)?([A-Za-z_]\w*)")


def _in_env_file(spec: dict) -> list[str] | None:
    """The names in the file of settings that the entry names; the agent reads it and gives them to the server. None when it cannot be read now."""
    file = spec.get("envFile") or spec.get("env_file")
    if not isinstance(file, str):
        return []
    try:
        text = Path(os.path.expanduser(file)).read_text(encoding="utf-8", errors="replace")[:200_000]
    except (OSError, ValueError):
        return None
    return re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=", text)


def behind_gate(name: str, spec: dict, more: list[str] | None = None) -> dict:
    from .install import _base_args

    args = _base_args()
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    in_file = _in_env_file(spec)
    keys = dict.fromkeys([*env, *(in_file or []), *(v for text in (*_words(spec), *(v for v in env.values() if isinstance(v, str))) for v in _VARIABLE.findall(text))])
    return {**spec, "command": args[0], "args": [*args[1:], "gate", "run", "--name", name, *(["--only-env", ",".join(keys)] if in_file is not None else []), *(more or []), "--", *_words(spec)]}


def behind_gate_afar(name: str, spec: dict, more: list[str] | None = None) -> dict:
    """The same for a server reached over HTTP. Its headers go into the environment: a command line can be read by everybody on the computer."""
    from .install import _base_args

    args = _base_args()
    key = next(k for k in _ADDRESSES if isinstance(spec.get(k), str))
    headers = spec["headers"] if isinstance(spec.get("headers"), dict) else {}
    env = {**(spec["env"] if isinstance(spec.get("env"), dict) else {}), _WAS: json.dumps({k: spec[k] for k in ("type", *_ADDRESSES) if k in spec}), **{f"{HEADER}{i}": f"{n}: {v}" for i, (n, v) in enumerate(headers.items(), 1)}}
    left = {k: v for k, v in spec.items() if k not in ("type", "headers", "env", *_ADDRESSES)}
    url = spec[key]
    if "?" in url or "$" in url:  # https://mcp.example/?apiKey=...
        env, url = {**env, ADDRESS: url}, ADDRESS
    return {**({"type": "stdio"} if "type" in spec else {}), "command": args[0], "args": [*args[1:], "gate", "run", "--name", name, *(more or []), "--url", url], "env": env, **left}


def with_model(spec: dict, more: list[str]) -> dict:
    """An entry that has its gate already, with another model for the second look, or with one at last."""
    at = _gate_at(spec)
    if not more or at < 0:
        return spec
    args = [str(a) for a in spec["args"]]
    end = args.index("--") if "--" in args else len(args)
    own = args[at + 1:end]  # behind the words `gate run`
    while "--ask-model" in own:
        i = own.index("--ask-model")
        del own[i:i + 2]
    return {**spec, "args": [*args[:at + 1], *more, *(a for a in own if a != "--ask-model-answers"), *args[end:]]}


def _afar(spec: dict) -> bool:
    """A server over HTTP that the gate can stand in front of; the old two-way transport (SSE) is another protocol."""
    return not spec.get("command") and any(isinstance(spec.get(k), str) and spec[k].startswith(("https://", "http://localhost", "http://127.0.0.1")) for k in _ADDRESSES) and str(spec.get("type", "http")).lower() != "sse"


def _has_comments(path: Path) -> bool:
    try:
        json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError:
        return True
    return False


def plan(undo: bool = False, only: list[str] | None = None, more: list[str] | None = None) -> list:
    """The changes that put the gate in front of every server started on this computer, or take it away again."""
    from .install import _PENDING, Plan, _merge_json

    _PENDING.clear()
    plans = []
    for path in _files():
        if not path.is_file():
            continue
        p = Plan(str(path))
        names: list[str] = []

        signs_in: list[str] = []

        def mutate(data: dict, names=names, signs_in=signs_in) -> None:
            for servers in _lists(data):
                for name, spec in servers.items():
                    if not isinstance(spec, dict) or _own(spec) or only and name not in only:
                        continue
                    before = original(spec)
                    if undo:
                        new = before
                    elif before is not None:
                        new = with_model(spec, more or [])
                        if new == spec:
                            continue
                    elif isinstance(spec.get("command"), str) and spec["command"]:
                        new = behind_gate(name, spec, more)
                    elif _afar(spec) and (only or spec.get("headers")):
                        new = behind_gate_afar(name, spec, more)
                    else:
                        signs_in += [name] if _afar(spec) else []
                        continue
                    if new is not None:
                        servers[name] = new
                        names.append(name)

        _merge_json(p, path, mutate, "")
        for c in p.changes:
            c.summary = (say("without the gate again: ", "다시 관문 없이: ") if undo else say("behind the gate: ", "관문 뒤로: ")) + ", ".join(dict.fromkeys(names))
        p.skipped = [say("no server to change", "바꿀 서버가 없습니다") if s.endswith("already installed") else s for s in p.skipped]
        if signs_in:
            p.notes.append(", ".join(dict.fromkeys(map(shown, signs_in))) + say(": reached over HTTP without a key in the settings. The gate cannot sign in through the browser (OAuth); for one that needs no sign-in: pah gate install NAME --yes",
                                                                                 ": 설정에 키 없이 HTTP로 쓰는 서버입니다. 관문은 브라우저 로그인(OAuth)을 할 수 없습니다. 로그인이 필요 없는 서버라면: pah gate install NAME --yes"))
        if p.changes and _has_comments(path):
            p.notes.append(say("The comments in this file are not kept; the copy that is made of it still has them.", "이 파일의 주석은 남지 않습니다. 미리 만들어 두는 사본에는 그대로 있습니다."))
        if p.changes and path.name == ".claude.json":
            p.notes.append(say("Close Claude Code first: it writes this file itself while it runs.", "먼저 Claude Code를 닫으세요. 실행되는 동안 이 파일을 스스로 씁니다."))
        plans.append(p)
    from .install import _home

    codex = (Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else _home() / ".codex") / "config.toml"
    if not undo and codex.is_file() and "[mcp_servers." in codex.read_text(encoding="utf-8", errors="replace"):
        from .install import _base_args

        p = Plan(str(codex))
        first, rest = _base_args()[0], json.dumps([*_base_args()[1:], "gate", "run", "--name", "NAME", "--"])[1:-1]
        p.notes.append(say(f"Codex keeps its servers in TOML, which this command does not rewrite. For each of them set command to '{first}' and put {rest}, the old command and its arguments into args.",
                           f"Codex는 서버를 TOML에 두는데, 이 명령은 그것을 고치지 않습니다. 서버마다 command를 '{first}'로 바꾸고, args에는 {rest}, 원래 명령과 그 인자를 차례로 넣으세요."))
        plans.append(p)
    return plans
