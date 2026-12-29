"""What `pah` says when it is asked nothing in particular: how this computer is protected, and what to type next.

Everything here is read from files that are on this computer already and takes a moment. Nothing is changed.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from . import __version__
from .lang import say
from .model import shown
from .outline import counted
from .screen import Look, cells

NAMES = {"claude-code": "Claude Code", "claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "antigravity": "Antigravity", "cursor": "Cursor", "copilot": "Copilot",
         "devin": "Devin", "kiro": "Kiro", "cline": "Cline"}


def facts() -> dict:
    """How this computer is protected, as `pah status --json` prints it. A part that cannot be read says so and stops nothing."""
    def ask(question):
        try:
            return question()
        except Exception as err:  # noqa: BLE001 - one damaged file must not hide the rest
            return {"error": f"{err.__class__.__name__}: {err}"}

    return {"version": __version__, "guard": ask(_guard), "steps": ask(_steps), "settings": ask(_settings), "servers": ask(_servers), "quarantine": ask(_quarantine),
            "trusted": ask(_trusted), "shields": ask(_shields)}


def _guard() -> dict:
    from .install import guarded

    return guarded()


def _steps() -> dict:
    from .session import KEEP_DAYS, deleted, lately

    some = lately()
    did = [event.get("action") for _, events in some for event in events]
    return {"days": KEEP_DAYS, "sessions": len(some), "steps": len(did), "stopped": did.count("deny"), "asked": did.count("ask"), "cut": sum(row["missing"] > 0 for row, _ in some) + deleted()}


def _settings() -> dict:
    from . import watch

    return {"baseline": watch.BASELINE.exists(), "changes": len(watch.check()) if watch.BASELINE.exists() else 0}


def _servers() -> dict:
    from .gatesetup import HOLDS, configured, every, original

    behind = [name for _, name, spec in configured() if original(spec) is not None]
    held = sum(w.get("kind") in HOLDS for d in every().values() if not d.get("damaged") for w in d.get("waiting", {}).values())
    return {"behind_the_gate": len(behind), "without": sorted({name for _, name, spec in configured() if original(spec) is None and spec.get("command")}), "held_back": held}


def _quarantine() -> int:
    from .protect import quarantined

    return len(quarantined())


def _trusted() -> int:
    from .guard import trusted_projects

    return len(trusted_projects())


def _shields() -> int:
    from . import shields

    return sum(not shields.expired(s) for s in shields.load())


def _listed(names: list[str]) -> str:
    names = [NAMES.get(n, n) for n in names]
    if len(names) < 2:
        return "".join(names)
    return ", ".join(names[:-1]) + say(" and ", ", ") + names[-1]


def week(days: int) -> str:
    return say(f"Last {days} days", f"지난 {days}일")


class Row(NamedTuple):
    what: str
    how: str
    command: str = ""  # to go on with
    style: str = ""  # the colour of a warning
    do: str = ""  # what the command is for, where `how` says only how things are


def rows(f: dict) -> list[Row]:
    """How this computer is protected, one line for each thing worth one."""
    out: list[Row] = []

    def row(*said: str) -> None:
        out.append(Row(*said))

    guard = f["guard"]
    what = say("Guard", "가드")
    if "error" in guard:
        row(what, say("the agents' settings could not be read: ", "에이전트 설정을 읽지 못했습니다: ") + guard["error"], "", "medium")
    elif not guard:
        row(what, say("no AI agent found on this computer", "이 컴퓨터에서 AI 에이전트를 찾지 못했습니다"))
    else:
        by = {state: [a for a, s in guard.items() if s == state] for state in ("on", "old", "broken", "unread", "off")}
        if by["broken"]:
            row(what, say(f"broken in {_listed(by['broken'])}: the hook cannot start, so nothing is checked there", f"{_listed(by['broken'])}에서 고장: 훅이 시작되지 않아 아무것도 확인하지 못합니다"),
                f"pah install {' '.join(by['broken'])}", "high", say(f"Repair the hook in {_listed(by['broken'])}. It shows the change first", f"{_listed(by['broken'])}의 훅 고치기. 바뀔 내용을 먼저 보여 줍니다"))
        if by["unread"]:
            row(what if not by["broken"] else "", say(f"not known in {_listed(by['unread'])}: its settings cannot be read", f"{_listed(by['unread'])}: 설정을 읽을 수 없어서 켜져 있는지 알 수 없습니다"),
                f"pah install {' '.join(by['unread'])}", "high", say(f"See which settings of {_listed(by['unread'])} cannot be read, and why", f"{_listed(by['unread'])}의 어떤 설정을 왜 읽을 수 없는지 보기"))
        if by["on"] or by["old"]:
            row(what if not (by["broken"] or by["unread"]) else "", say(f"on in {_listed(by['on'] + by['old'])}", f"{_listed(by['on'] + by['old'])}에서 켜져 있습니다"))
        if by["old"]:
            row("", say(f"from another version in {_listed(by['old'])}", f"{_listed(by['old'])}의 훅은 다른 버전의 것입니다"), f"pah install {' '.join(by['old'])}", "medium",
                say(f"The hook in {_listed(by['old'])} is from another version. Bring it up to date", f"{_listed(by['old'])}의 훅은 다른 버전의 것입니다. 이 버전으로 맞추기"))
        if by["off"]:
            first = not (by["on"] or by["old"] or by["broken"] or by["unread"])
            row(what if first else "", say(f"not on in {_listed(by['off'])}", f"{_listed(by['off'])}에는 켜져 있지 않습니다"), "pah install" if first else f"pah install {' '.join(by['off'])}", "medium",
                say(f"Put the guard in front of {_listed(by['off'])}. It shows the change first", f"{_listed(by['off'])}에 가드 켜기. 바뀔 내용을 먼저 보여 줍니다"))
    steps = f["steps"]
    if steps.get("steps"):
        stopped, asked = steps["stopped"], steps.get("asked", 0)
        row(week(steps["days"]),
            say(f"{counted(steps['steps'], 'step')} of your agents checked, {stopped:,} stopped" + (f", {asked:,} asked about" if asked else ""),
                f"에이전트의 단계 {steps['steps']:,}개를 확인하고 {stopped:,}개를 막았습니다" + (f". 먼저 물어본 것은 {asked:,}개입니다" if asked else "")),
            "pah session list" if stopped or asked else "")
    if cut := steps.get("cut"):
        row(say("Records", "기록"), say(f"something other than pah cut or deleted the record of {counted(cut, 'session')}", f"pah가 아닌 무언가가 세션 {cut}개의 기록을 자르거나 지웠습니다"), "pah session list", "high")
    settings = f["settings"]
    if "error" in settings:
        row(say("Settings", "설정"), say("the baseline could not be read: ", "기준을 읽지 못했습니다: ") + settings["error"], "pah log verify", "medium")
    elif settings["changes"]:
        n = settings["changes"]
        row(say("Settings", "설정"), say(f"{n} change{'' if n == 1 else 's'} to your agents' settings since you last accepted them", f"받아들인 뒤로 에이전트 설정이 {n}곳 바뀌었습니다"), "pah watch check", "medium")
    elif settings["baseline"]:
        row(say("Settings", "설정"), say("your agents' settings are as you accepted them", "에이전트 설정이 받아들인 그대로입니다"))
    elif guard and "error" not in guard:
        row(say("Settings", "설정"), say("no baseline yet, so nobody notices when something changes your agents' settings", "기준이 아직 없어서, 무언가 에이전트 설정을 바꿔도 알 수 없습니다"), "pah watch init")
    servers = f["servers"]
    if servers.get("held_back"):
        row(say("MCP servers", "MCP 서버"), say(f"{counted(servers['held_back'], 'tool')} held back until you have looked at {'it' if servers['held_back'] == 1 else 'them'}", f"도구 {servers['held_back']}개를 멈춰 두었습니다. 살펴봐 주세요"), "pah gate list", "medium")
    if without := servers.get("without"):
        few = ", ".join(shown(name) for name in without[:4]) + (say(" and more", " 등") if len(without) > 4 else "")
        row(say("MCP servers", "MCP 서버") if not servers.get("held_back") else "", say(f"without the gate: {few}", f"관문 없이 도는 것: {few}"), "pah gate install")
    elif servers.get("behind_the_gate") and not servers.get("held_back"):
        row(say("MCP servers", "MCP 서버"), say("all behind the gate", "모두 관문 뒤에 있습니다"))
    if f["quarantine"] and isinstance(f["quarantine"], int):
        row(say("Quarantine", "격리"), say(f"{f['quarantine']} item{'' if f['quarantine'] == 1 else 's'} moved away", f"{f['quarantine']}개를 옮겨 두었습니다"), "pah quarantine list")
    if f["shields"] and isinstance(f["shields"], int):
        row(say("Shields", "차단 규칙"), say(f"{f['shields']} for an attack happening now", f"지금 벌어지는 공격에 대한 규칙 {f['shields']}개"), "pah shield list")
    return out


def headline(f: dict) -> tuple[str, str, str]:
    """(verdict, one word, one sentence) on how this computer is protected."""
    guard = f["guard"]
    if "error" in guard:
        return "incomplete", say("UNKNOWN", "알 수 없음"), say("The settings of your agents could not be read.", "에이전트 설정을 읽지 못했습니다.")
    if not guard:
        return "incomplete", say("NO AGENT", "에이전트 없음"), say("No AI agent was found on this computer.", "이 컴퓨터에서 AI 에이전트를 찾지 못했습니다.")
    broken, off = [a for a, s in guard.items() if s == "broken"], [a for a, s in guard.items() if s == "off"]
    unread = [a for a, s in guard.items() if s == "unread"]
    on = [a for a in guard if a not in broken and a not in off and a not in unread]
    if broken:
        return ("block", say("BROKEN", "고장"), say(f"The guard cannot start in {_listed(broken)}. Nothing is checked there.", f"{_listed(broken)}에서 가드가 시작되지 않습니다. 거기서는 아무것도 확인하지 못합니다."))
    if unread:
        return ("incomplete", say("UNKNOWN", "알 수 없음"), say(f"The settings of {_listed(unread)} cannot be read, so it is not known whether the guard runs there.",
                                                            f"{_listed(unread)}의 설정을 읽을 수 없어서, 거기서 가드가 도는지 알 수 없습니다."))
    if not on:
        return "warn", say("OFF", "꺼짐"), say(f"The guard is not on yet in {_listed(off)}.", f"{_listed(off)}에 아직 가드가 켜져 있지 않습니다.")
    if off:
        return "warn", say("PARTLY ON", "일부만 켜짐"), say(f"The guard is on in {_listed(on)}. It is not on in {_listed(off)}.", f"{_listed(on)}에는 가드가 켜져 있습니다. {_listed(off)}에는 아직입니다.")
    return "pass", say("ON", "켜짐"), say(f"The guard stands in front of {_listed(on)}.", f"가드가 {_listed(on)} 앞에 서 있습니다.")


def status(look: Look, f: dict | None = None) -> list[str]:
    some = rows(facts() if f is None else f)
    wide = max((cells(row.what) for row in some), default=0) + 2
    out = []
    for row in some:
        out += look.flow([(row.style, row.how), ("strong", row.command)], "  " + look.ink("quiet", row.what) + " " * (wide - cells(row.what)))
    return out


# (command, in Korean when it differs, what it is for, the same in Korean)
CHECK = [
    ("pah <folder or git URL>", "pah <폴더나 git 주소>", "a repository, package, skill, MCP server or download", "레포지토리, 패키지, 스킬, MCP 서버, 확장, 내려받은 파일"),
    ('pah check-command "<command>"', 'pah check-command "<명령>"', "a command somebody told you to run", "누가 실행하라고 한 명령"),
    ("pah appsec <folder>", "pah appsec <폴더>", "your own app, for the 16 holes attackers try first", "내가 만든 앱에서 공격자가 먼저 시도하는 구멍 16가지"),
    ("pah checkup", "", "this computer: exposed keys, risky settings, known traces", "이 컴퓨터: 드러난 키, 위험한 설정, 알려진 공격의 흔적"),
]
GROUPS = [
    ("Before you use something", "쓰기 전에", [
        CHECK[0], CHECK[1],
        ("pah diff <old> <new>", "pah diff <이전 것> <새것>", "what an update does that the old version did not", "업데이트가 이전 버전이 하지 않던 무엇을 하는지"),
    ]),
    ("Your own app", "내가 만든 앱", [
        CHECK[2],
        ("pah pqc <folder>", "pah pqc <폴더>", "cryptography that a quantum computer would break", "양자 컴퓨터가 깨뜨릴 암호를 쓰는 곳"),
    ]),
    ("Your agents", "에이전트", [
        ("pah demo", "", "an attack on an agent and what the guard does about it, in a few seconds", "에이전트가 당하는 공격과 가드가 하는 일을 몇 초 만에 보여 줍니다"),
        ("pah install", "", "puts the guard into every agent it finds; shows the change first", "찾은 에이전트마다 가드를 답니다. 바뀔 내용을 먼저 보여 줍니다"),
        ("pah uninstall", "", "takes it out again, down to the last line; shows the change first", "넣은 것을 한 줄도 남기지 않고 뺍니다. 바뀔 내용을 먼저 보여 줍니다"),
        ("pah session show latest", "", "what your agent did, step by step, and why a step was stopped", "에이전트가 한 일을 단계별로, 막았다면 그 이유까지"),
        ("pah live", "", "what your agents do, while they do it", "에이전트가 하는 일을 그 자리에서 보여 줍니다"),
        ("pah gate install", "", "stands between your agents and their MCP servers", "에이전트와 MCP 서버 사이에 관문을 세웁니다"),
        ("pah watch check", "", "what changed in your agents' settings since you accepted them", "받아들인 뒤 에이전트 설정에서 바뀐 것"),
        ("pah trust <folder>", "pah trust <폴더>", "your own project: no scan before setup from now on", "내가 만든 프로젝트는 설치 전 검사를 건너뜁니다"),
    ]),
    ("This computer", "이 컴퓨터", [
        ("pah checkup", "", "exposed keys, risky settings, known traces; takes seconds", "드러난 키, 위험한 설정, 알려진 공격의 흔적. 몇 초 걸립니다"),
        ("pah sweep", "", "downloads, code folders, skills and extensions too; takes minutes", "내려받은 파일, 코드 폴더, 스킬, 확장까지. 몇 분 걸립니다"),
        ("pah protect", "", "keeps watching for new downloads and clones", "새로 내려받거나 복제한 것을 계속 지켜봅니다"),
        ("pah quarantine list", "", "what was moved away, and how to get it back", "격리한 것과 되돌리는 방법"),
        ("pah status", "", "how this computer is protected", "이 컴퓨터가 어떻게 보호되고 있는지"),
    ]),
    ("When something happened", "일이 벌어졌을 때", [
        ("pah incident check", "", "traces of known attacks on this computer", "이 컴퓨터에 남은 알려진 공격의 흔적"),
        ("pah incident show <name>", "pah incident show <이름>", "what to do about one, in the order that matters", "그 공격에 대해 할 일을 순서대로"),
        ("pah shield add", "", "blocks a hijacked package or host until the fix is out", "탈취된 패키지나 호스트를 고쳐질 때까지 막습니다"),
        ("pah log verify", "", "did something change your protection?", "누가 내 보호 설정을 바꿨는지"),
    ]),
]


def _commands(look: Look, some: list[tuple[str, str, str, str]], wide: int) -> list[str]:
    out = []
    for command, korean, what, was in some:
        name = say(command, korean or command)
        out += look.flow(say(what, was), "  " + look.ink("strong", name) + " " * (wide - cells(name)), " " * (wide + 2))
    return out


def _wide(some: list[tuple[str, str, str, str]]) -> int:
    return max(cells(say(command, korean or command)) for command, korean, _, _ in some) + 2


def screen(look: Look) -> str:
    """The answer to a bare `pah`."""
    out = [look.ink("strong", f"agent-white-hat {__version__}"),
           *look.flow(say("It reads what your AI agents are about to open, install and run, and stops what would hurt you.",
                          "AI 에이전트가 열고 설치하고 실행하려는 것을 먼저 읽고, 해가 될 것을 막습니다."))]
    if now := status(look):
        out += ["", look.ink("strong", say("This computer", "이 컴퓨터")), "", *now]
    out += ["", look.ink("strong", say("Check something", "확인하기")), "", *_commands(look, CHECK, _wide(CHECK)), "",
            *look.flow([("strong", "pah help"), ("", say("shows every command, and pah <command> --help explains one.", "모든 명령을 보여 줍니다. pah <명령> --help는 하나를 설명합니다."))])]
    return "\n".join(line.rstrip() for line in out)


def helped(look: Look) -> str:
    """The answer to `pah help`: every command, by what a person wants."""
    wide = max(_wide(some) for _, _, some in GROUPS)
    out = look.flow(say("Checks what your AI agents open, install and run. It reads files and never runs them, and nothing leaves this computer unless you ask for it.",
                        "AI 에이전트가 열고 설치하고 실행하는 것을 확인합니다. 파일을 읽기만 하고 실행하지 않으며, 직접 요청하지 않으면 아무것도 이 컴퓨터를 떠나지 않습니다."))
    for title, korean, some in GROUPS:
        out += ["", look.ink("strong", say(title, korean)), "", *_commands(look, some, wide)]
    out += ["", *look.flow(say("pah <command> --help explains one of them, and pah completion lets the Tab key finish them. For programs there are scan --json or --sarif, mcp, hook and rules.",
                               "pah <명령> --help가 하나씩 설명하고, pah completion은 Tab 키로 이어서 쓰게 해 줍니다. 프로그램용으로는 scan --json이나 --sarif, mcp, hook, rules가 있습니다."))]
    out += look.flow(say("A check ends with 0 for pass, 1 for warn, 2 for block and 3 for incomplete. --lang or PAH_LANG (en, ko) sets the language.",
                         "검사는 통과면 0, 경고면 1, 차단이면 2, 불완전이면 3으로 끝납니다. 언어는 --lang이나 PAH_LANG(en, ko)으로 정합니다."))
    return "\n".join(line.rstrip() for line in out)


def unknown(word: str, known: list[str]) -> str:
    """What to say about a first word that is no command and no file."""
    from difflib import get_close_matches

    if re.fullmatch(r"\w[\w.-]*/\w[\w.-]*", word):
        return say(f"there is no {word} here. For the repository on GitHub: pah https://github.com/{word}", f"여기에 {word}이(가) 없습니다. GitHub에 있는 것이라면: pah https://github.com/{word}")
    if re.search(r"[/\\.]", word):
        return say(f"not found: {word}", f"찾지 못했습니다: {word}")
    near = get_close_matches(word.lower(), known, 2, 0.6)
    if near:
        return say(f"no command {word!r}. Did you mean {' or '.join('pah ' + n for n in near)}?", f"{word!r}라는 명령은 없습니다. 혹시 {' 또는 '.join('pah ' + n for n in near)}?")
    return say(f"no command {word!r}, and no file or folder of that name here. pah help shows every command.", f"{word!r}라는 명령도, 그런 이름의 파일이나 폴더도 없습니다. pah help가 모든 명령을 보여 줍니다.")
