"""Command line: what each command does with its words, and how it answers. The start screen and the help are in start.py, the report in
report.py and page.py."""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from . import __version__, lang
from .lang import say
from .model import EXIT_CODES

FAIL_ORDER = {"block": 2, "warn": 1, "incomplete": 1, "pass": 0}


class _Terminal:
    """A stream on a terminal that passes on this program's own colours and shows every other control character as text: names,
    paths and messages from what is being checked must not move the cursor, set the title or hide a line. What goes into a pipe or a
    file may be shown on a terminal later (`pah watch check | cat`): there the letters stay as they are, since JSON holds them so."""

    def __init__(self, stream, piped: bool = False):
        from .screen import CODES, RESET

        self._stream = stream
        self._unsafe = re.compile("|".join(re.escape(c) for c in (*dict.fromkeys(CODES.values()), RESET)) + (r"|[\x00-\x08\x0b\x0c\x0e-\x1f]" if piped else r"|[\x00-\x08\x0b-\x1f\x7f-\x9f]"))

    def write(self, text: str) -> int:
        self._stream.write(self._unsafe.sub(lambda m: m.group() if len(m.group()) > 1 else f"\\x{ord(m.group()):02x}", text))
        return len(text)

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def _stdio(people: bool = True) -> None:
    """Consoles get Unicode through the console API; pipes and files get the letters their reader takes, whatever the locale's code page."""
    from .pipes import encoding

    if sys.stdout is not None and not isinstance(sys.stdout, _Terminal) and hasattr(sys.stdout, "isatty"):
        sys.stdout = _Terminal(sys.stdout, piped=not sys.stdout.isatty())
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            if hasattr(stream, "isatty") and not stream.isatty():
                letters = encoding(stream, "한글│" if lang.now() == "ko" else "") if people else "utf-8"
                stream.reconfigure(encoding=letters, errors="replace" if letters == "utf-8" else "pah-missing")
            else:
                stream.reconfigure(errors="replace")


def _doing(stage: str, done: int, total: int) -> str:
    """What a check that takes a while is doing, for the line at the bottom of the screen."""
    if stage == "clone":
        return say("Fetching the repository", "레포지토리를 가져오는 중")
    if stage == "read":
        return say(f"Reading files: {done:,}", f"파일 읽는 중: {done:,}개")
    if stage == "start":
        return say(f"Looking for what runs on its own: {done:,} of {total:,} files", f"저절로 실행되는 것 찾는 중: 파일 {total:,}개 중 {done:,}개")
    if stage == "rules":
        return say(f"Checking the code: {100 * done // max(1, total)}%", f"코드 확인하는 중: {100 * done // max(1, total)}%")
    if stage == "engine":
        return say("Asking the antivirus engine of this computer", "이 컴퓨터의 백신에 묻는 중")
    if stage == "online":
        return say("Asking the registries about the packages", "레지스트리에 패키지를 묻는 중")
    if stage == "place":
        return say(f"Checking this computer: {done:,} of {total:,} items", f"이 컴퓨터 확인하는 중: {total:,}개 중 {done:,}개")
    return say("Checking", "확인하는 중")


def _data(text: str) -> str:
    """JSON for whoever reads the output: in UTF-8 as it is, elsewhere with every letter outside ASCII escaped."""
    from .pipes import escaped

    return text if (getattr(sys.stdout, "encoding", None) or "utf-8").lower().replace("-", "") == "utf8" else escaped(text)


def _json(what, indent: int = 1) -> str:
    return _data(json.dumps(what, indent=indent, ensure_ascii=False))


def _waiting():
    from .screen import Waiting

    return Waiting(_doing)


def _look():
    from .screen import Look

    return Look.at(sys.stdout)


def _deliver(args, rep, subject: str = "scan", steps: bool = False, sections: tuple = (), more: dict | None = None) -> int:
    """A report in the form that was asked for: text for a person, JSON, SARIF, a page for the browser. The exit code is its verdict."""
    from . import report as render
    from .screen import Look

    output = getattr(args, "output", None)
    if args.format == "json":
        out = json.dumps({**rep.to_dict(), **more}, indent=2, ensure_ascii=False) if more else render.as_json(rep)
    elif args.format == "sarif":
        out = render.sarif(rep)
    else:
        out = render.text(rep, lang=lang.now(), verbose=getattr(args, "verbose", False), subject=subject, look=Look() if output else _look(), steps=steps, hints=True, sections=sections)
    if output:
        _write(output, out)
    else:
        print(_for_a_runner(out if args.format == "text" else _data(out)))
    if args.html or args.open:
        from .page import page

        _as_page(args, page(rep, lang.now(), subject, sections))
    prefix = None
    if getattr(args, "github", False):
        from .ci import github, workspace_prefix

        prefix = workspace_prefix(args.target)
        github(rep, prefix=prefix, lang=lang.now(), subject=subject)
    if getattr(args, "sarif_out", None):
        _write(args.sarif_out, render.sarif(rep, base=prefix or ""))
    verdict = rep.verdict
    if fail_on := getattr(args, "fail_on", None):
        return EXIT_CODES[verdict] if FAIL_ORDER[verdict] >= FAIL_ORDER[fail_on] else 0
    return EXIT_CODES[verdict]


def _as_page(args, page: str) -> None:
    """Write a page where --html says, or to a new folder of this computer's temporary files, and show it when --open asks for that."""
    if args.html:
        file = Path(args.html)
    else:
        import tempfile

        file = Path(tempfile.mkdtemp(prefix="pah-report-")) / "report.html"
    _write(file, page)
    print(say(f"As a page: {file}", f"페이지: {file}"), file=sys.stderr)
    if args.open:
        import webbrowser

        webbrowser.open(file.resolve().as_uri())


def cmd_scan(args) -> int:
    from .scan import scan

    if args.deep and not Path(args.target).exists():
        raise RuntimeError("--deep reviews files on disk: clone the repository first (`git clone --no-recurse-submodules "
                           "<url>`), then run `pah scan <folder> --deep`")
    with _waiting():
        rep = scan(args.target, max_seconds=args.max_seconds, online=args.online, av=getattr(args, "av", False), parallel=True)
        if args.deep:
            from .review import review

            rep.review = review(rep, args.target, provider=args.provider, model=args.model)
    return _deliver(args, rep, steps=getattr(args, "audit", False))


def _wrong(err: Exception) -> str:
    """What went wrong, in the reader's language."""
    return lang.of_message(str(err), lang.now())


def _write(target: str, text: str) -> None:
    """A report on disk. A file name that is no valid Unicode is spelled out: a report that cannot be written reports nothing."""
    Path(target).write_text(text + "\n", encoding="utf-8", errors="backslashreplace")


def _for_a_runner(text: str) -> str:
    """A report printed inside GitHub Actions quotes the checked files, and the runner obeys `::command::` and `##[command]` in the log."""
    if os.environ.get("GITHUB_ACTIONS", "").lower() != "true":
        return text
    from .ci import no_commands

    return no_commands(text)


def cmd_appsec(args) -> int:
    """The user's own web app: the sixteen holes attackers try first, read from the code."""
    from .appsec import check

    asked = None
    if args.confirm:
        asked = _ask_the_app(args)
        if isinstance(asked, int):
            return asked
        rep, asked = asked
        from .confirm import section
    else:
        with _waiting():
            rep = check(args.target, max_seconds=args.max_seconds)
    return _deliver(args, rep, "app", steps=True, sections=(section(asked, lang.now()),) if asked else (), more={"confirmation": asked.to_dict()} if asked else None)


def _ask_the_app(args):
    """The report and what the running app answered, or an exit code when it could not be asked."""
    from .addresses import Addresses
    from .appsec import check
    from .confirm import NotLocal, confirm, local, marks_of

    headers = {}
    for said in args.header or ():
        name, colon, value = said.partition(":")
        if not colon or not re.fullmatch(r"[A-Za-z0-9-]{1,60}", name.strip()) or re.search(r"[\r\n]", value):
            print(f"pah: --header takes NAME: VALUE, not {name.strip()[:40]!r}", file=sys.stderr)
            return 2
        headers[name.strip()] = value.strip()
    try:
        local(args.confirm)  # before the files are read: a wrong address should not cost a minute
    except (NotLocal, ConnectionError) as err:
        print(f"pah: {_wrong(err)}", file=sys.stderr)
        return 2
    seen: list = []
    with _waiting():
        rep = check(args.target, max_seconds=args.max_seconds, seen=seen)
    root = Path(args.target)
    return rep, confirm(args.confirm, rep.sorted_findings(), Addresses(seen[-1] if seen else None), marks_of(root) if root.is_dir() else [], headers)


def cmd_pqc(args) -> int:
    """Where a project relies on cryptography a quantum computer would break. An inventory: it never fails a build."""
    from . import pqc

    if args.server:
        from concurrent.futures import ThreadPoolExecutor

        from . import pqserver
        if args.cbom or args.target != ".":
            print(say("pah: --server asks servers and reads no folder; run the two apart", "pah: --server는 서버에 묻고 폴더는 읽지 않습니다. 둘을 따로 실행하세요"), file=sys.stderr)
            return 2
        with ThreadPoolExecutor(8) as pool:
            rows = list(pool.map(pqserver.check, args.server))
        print(_json({"servers": rows}) if args.json else pqserver.render(rows, lang.now(), _look()))
        return 0
    with _waiting():
        result = pqc.inventory(args.target)
    if args.cbom:
        print(_json(pqc.cbom(result)))
    else:
        print(_json(result) if args.json else pqc.render(result, lang.now(), look=_look()))
    return 0


def cmd_diff(args) -> int:
    from .diff import diff, section

    with _waiting():
        rep = diff(args.old, args.new, source=args.source, max_seconds=args.max_seconds)
    return _deliver(args, rep, steps=True, sections=(section(rep, lang.now()),))


JUDGED = {"deny": ("block", "BLOCK"), "ask": ("warn", "WARN"), "defer": ("pass", "PASS")}


def cmd_check_command(args) -> int:
    import shlex

    from .guard import check_command

    command = args.command[0] if len(args.command) == 1 else shlex.join(args.command)
    d = check_command(command, args.cwd or os.getcwd(), scan_repos=not args.no_scan, record=False)
    if args.json:
        print(_json({"action": d.action, "reason": d.reason, "findings": [f.to_dict() for f in d.findings], "shields": d.shields, "project": d.project}, 2))
    else:
        print("\n".join(_judged(command, d)))
    return {"defer": 0, "ask": 1, "deny": 2}[d.action]


def _judged(command: str, d) -> list[str]:
    """What a person reads about a command: may I run it, what speaks against it, and why that matters."""
    from .asking import line as worded
    from .guard import OF_THE_PROJECT
    from .lang import of_message, of_rule
    from .model import Finding, clip, rank, shown
    from .outline import WORDS
    from .screen import at_home, cells, homes_in, typed

    look, words = _look(), WORDS[lang.now()]
    verdict, label = JUDGED[d.action]
    sentence = {"block": say("Do not run this.", "실행하지 마세요."), "warn": say("Think before you run this.", "실행하기 전에 확인하세요."),
                "pass": say("Nothing known speaks against this command. That is no proof that it is safe.", "이 명령에서 걸리는 것을 찾지 못했습니다. 안전하다는 증명은 아닙니다.")}[verdict]
    out = [*look.flow([(verdict, f" {label} "), ("said", sentence)]), ""]
    lines = [line for line in command.splitlines() if line.strip()] or [command]
    for line in lines[:8]:
        out += look.code(clip(line, 1000), "  " + look.ink("quiet", "│ "), "" if verdict == "pass" else "mark")
    if len(lines) > 8:
        out.append("  " + look.ink("quiet", say(f"and {len(lines) - 8:,} more lines", f"그리고 {len(lines) - 8:,}줄 더")))
    by: dict[str, list[Finding]] = {}
    for f in sorted(d.findings, key=lambda f: -rank(f.severity)):
        if rank(f.severity) >= rank("medium"):
            by.setdefault(f.rule, []).append(f)
    wide = max(cells(words["why"]), cells(words["fix"])) + 2
    for ident, some in list(by.items())[:5]:
        title, why, fix = of_rule(ident, lang.now())
        out += ["", *look.between([("strong", title)], ident, "  ")]
        for message in dict.fromkeys(re.sub(r"^(?:[^:]{3,60}: )+", "", f.message) for f in some[:3]):  # the same thing in another spelling of the command
            out += look.flow(clip(of_message(message, lang.now()), 300), "  ", "    ")
        for word, text in ((words["why"], why), (words["fix"], fix)):
            if text:
                out += look.flow(text, "  " + look.ink("quiet", word) + " " * (wide - cells(word)), " " * (wide + 2))
    known = {(f.rule, f.message) for f in d.findings}  # these have a place of their own, like shields and the project
    rest = [part for part in d.parts if not part.startswith(("agent-white-hat shield ", *OF_THE_PROJECT)) and not (part in d.told and known.issuperset(d.told[part][1]))]
    for thing in map(homes_in, map(worded, d.why(rest))):
        out += ["", *look.flow(thing + ("" if thing.endswith((".", "?", ")")) else "."), "  ")]
    if d.project and d.project["verdict"] in ("block", "warn", "incomplete"):
        there = d.project
        out += ["", *look.between([("strong", say("It also runs the setup of the project in this folder", "이 폴더에 있는 프로젝트의 설치 과정도 함께 실행합니다"))], "", "  "),
                *look.flow([("", at_home(there["path"])), (there["verdict"], f" {there['verdict'].upper()} ")], "  ")]
        worst = [f for f in there["top"] if rank(f["severity"]) >= rank("medium")] if there["verdict"] != "incomplete" else []
        for f in worst[:3]:
            title, message = of_rule(f["rule"], lang.now())[0], clip(of_message(f["message"], lang.now()), 300)
            out += look.flow([(f["severity"], words[f["severity"]].upper()), ("said", title), ("", f"{shown(f['path'])}{':' + str(f['line']) if f['line'] else ''}"), ("", message)], "  - ", "    ")
        out += [line for text in ([] if worst else there["incomplete"][:3]) for line in look.flow(shown(of_message(text, lang.now())), "  - ", "    ")]
        out.append("      " + look.ink("strong", f"pah audit {typed(there['path'], say('<folder>', '<폴더>'))}"))
    for s in d.shields:
        watching, stops = s["mode"] == "monitor", s["action"] == "deny"
        said = (say("A shield that only watches: turned on, it would stop this", "지켜보기만 하는 차단 규칙: 켜면 이것을 막습니다") if stops else
                say("A shield that only watches: turned on, it would ask first", "지켜보기만 하는 차단 규칙: 켜면 먼저 물어봅니다")) if watching else (
                say("A shield stops this", "차단 규칙이 이것을 막습니다") if stops else say("A shield asks first", "차단 규칙이 먼저 물어보게 합니다"))
        out += ["", *look.between([("strong", said)], s["id"], "  "), *look.flow(f"{shown(s['title'])}: {of_message(s['why'], lang.now())}", "  ", "    ")]
        if not watching:
            out += look.flow(clip(" ".join(x for x in (s["reason"], s["ref"]) if x), 600), "  ", "    ")
            out += look.flow([("quiet", say(f"in force until {s['expires'][:10]}", f"{s['expires'][:10]}까지"))], "  ")
    return [line.rstrip() for line in out]


def cmd_hook(args) -> int:
    from .hooks import main as hook_main

    return hook_main(args.event, args.agent)


def _tell(*lines: str | list) -> None:
    """Sentences on a person's screen: each is broken where the screen ends, and a (sentence, command) pair ends in the command."""
    look = _look()
    for line in lines:
        for row in look.flow([("", line)] if isinstance(line, str) else [("", line[0]), ("strong", line[1])]):
            print(row.rstrip())


def cmd_watch(args) -> int:
    from . import watch
    from .model import shown
    from .outline import WORDS
    from .screen import at_home, cells

    if args.action in ("init", "accept"):
        snap = watch.init()
        n = sum(1 for e in snap["files"].values() if e.get("exists"))
        keys = len(snap.get("run_keys", {}))
        _log(f"watch-{args.action}", files=n, folders=len(snap["dirs"]), **_state("baseline.json"))
        _tell(say(f"Remembered: {n} settings files of your agents and shells, {len(snap['dirs'])} folders" + (f" and {keys} programs that start with Windows." if keys else "."),
                  f"기억했습니다: 에이전트와 셸의 설정 파일 {n}개, 폴더 {len(snap['dirs'])}개" + (f", Windows와 함께 시작하는 프로그램 {keys}개." if keys else ".")),
              (say("From now on this shows what something changed:", "이제부터 무엇이 바뀌었는지는 이 명령이 보여 줍니다:"), "pah watch check"))
        return 0
    if not watch.BASELINE.exists():
        if args.json:
            print("[]")
        else:
            _tell((say("Nothing is remembered yet. Once your agents are set up the way you want them:", "아직 기억해 둔 것이 없습니다. 에이전트를 원하는 대로 설정한 뒤에 실행하세요:"), "pah watch init"))
        return 3
    changes = watch.check()
    if args.json:
        print(_json(changes, 2))
    elif not changes:
        _tell(say("The settings of your agents and shells are as you accepted them.", "에이전트와 셸의 설정이 받아들인 그대로입니다."))
    else:
        look, words = _look(), WORDS[lang.now()]
        n = len(changes)
        print(look.ink("strong", say(f"{n} change{'' if n == 1 else 's'} since you accepted the settings", f"설정을 받아들인 뒤로 {n}곳이 바뀌었습니다")) + "\n")
        by: dict[tuple[str, str], list[dict]] = {}
        for c in changes:
            by.setdefault((c["label"], c["path"]), []).append(c)
        for (label, path), some in by.items():
            print("\n".join(look.flow([("strong", shown(lang.of_message(label, lang.now()))), ("quiet", shown(at_home(path)))], "  ")))
            for c in some:
                word = words[c["severity"]].upper()
                print("\n".join(look.flow(shown(lang.of_message(c["change"], lang.now())), "    " + look.ink(c["severity"], word) + " " * ((10 if word.isascii() else 6) - cells(word)))))
            print()
        if all(c["severity"] == "info" for c in changes):
            _tell((say("To remember the settings as they are now:", "지금 설정을 기억해 두려면:"), "pah watch accept"))
        else:
            _tell((say("Was it you?", "직접 바꾸셨나요?"), "pah watch accept"),
                  say("If not, find out what did it before you use your agents again.", "아니라면, 에이전트를 다시 쓰기 전에 무엇이 바꿨는지부터 찾으세요."))
    return 2 if any(c["severity"] in ("high", "critical") for c in changes) else (1 if changes else 0)


def cmd_checkup(args) -> int:
    from .checkup import run

    with _waiting():
        rep = run()
    return _deliver(args, rep, "computer", steps=True)


KINDS = {"downloads": ("download", "내려받은 것"), "code": ("code folder", "코드 폴더"), "agent": ("skill or plugin of an agent", "에이전트의 스킬이나 플러그인"),
         "extensions": ("editor extension", "편집기 확장"), "startup": ("starts with this computer", "컴퓨터와 함께 시작")}


def render_sweep(rep: dict, lang: str = "en", look=None) -> str:
    """The whole computer on one screen: what must not be used first, the rest counted."""
    from .lang import of_message
    from .model import clip, rank, shown
    from .outline import WORDS, engine_said
    from .screen import Look, at_home, cells

    ko, words, look = lang == "ko", WORDS["ko" if lang == "ko" else "en"], look or Look()
    items, verdict = rep["items"], rep["verdict"]
    sentence = {
        "block": ("Something on this computer should not be opened, installed or run.", "이 컴퓨터에 열거나 설치하거나 실행하면 안 되는 것이 있습니다."),
        "warn": ("Look at the things below.", "아래 항목을 살펴보세요."),
        "incomplete": ("Parts could not be read, so this is not a clean result.", "일부를 읽지 못했으므로 깨끗하다는 결과가 아닙니다."),
        "pass": ("Nothing found.", "발견한 것이 없습니다."),
    }[verdict][ko]
    passed = [it for it in items if it["verdict"] == "pass"]
    cached = sum(1 for it in passed if it.get("cached"))
    places = sum(len(v) for v in rep["places"].values())
    count = (f"{places}곳에서 {len(items)}개를 확인했습니다({rep['seconds']}초). 문제가 없는 것은 {len(passed)}개입니다" + (f"(지난 검사 뒤로 그대로인 것 {cached}개)" if cached else "") if ko else
             f"Checked {len(items)} item{'' if len(items) == 1 else 's'} in {places} place{'' if places == 1 else 's'} ({rep['seconds']} s); nothing found in {len(passed)} of them"
             + (f" ({cached} unchanged since the last sweep)" if cached else ""))
    out = [*look.flow([(verdict, f" {verdict.upper()} "), ("said", sentence)]), "", *look.flow(count + ".", "  ")]

    def found(rows: list[dict], under: str) -> None:
        for f in rows:
            where = shown(at_home(f"{f['path']}:{f['line']}" if f.get("line") else f["path"]))
            out.extend(look.flow([(f["severity"], words[f["severity"]]), ("", shown(clip(of_message(f["message"], lang), 200))), ("quiet", where), ("quiet", f["rule"])], under, under + "  "))

    for it in items:
        if it["verdict"] == "pass":
            continue
        out += ["", *look.flow([(it["verdict"], f" {it['verdict'].upper()} "), ("strong", shown(at_home(it["path"]))), ("quiet", KINDS.get(it["kind"], (it["kind"],) * 2)[ko])], "  ", "    ")]
        found(sorted(it["findings"], key=lambda f: -rank(f["severity"]))[:3], "    ")
        if it.get("note"):
            out += look.flow(shown(of_message(it["note"][:200], lang)), "    ")
        if it.get("quarantined"):
            out += look.flow([("", ("격리했습니다:" if ko else "Moved into quarantine:")), ("said", ", ".join(it["quarantined"]))], "    ")
        for x in (it.get("left") or [])[:20]:
            out += look.flow(("옮기지 못했습니다: " if ko else "NOT moved: ") + shown(of_message(x, lang)), "    ", "      ")
    engine, host, wide = rep.get("engine") or {}, rep.get("computer"), max(cells(words["antivirus"]), cells(words["this_computer"])) + 2
    beside: list[list[str]] = []

    def row(name: str, parts: list[tuple[str, str]]) -> None:
        beside.append(look.flow(parts, "  " + look.ink("quiet", name) + " " * (wide - cells(name))))

    if engine:
        said, notes = engine_said(engine, lang, "이 컴퓨터에 없어서 실행 파일을 백신으로 확인하지 못했습니다" if ko else "none on this computer, so programs were not checked against known viruses")
        row(words["antivirus"], [("", said)])
        beside += [look.flow([("", note)], "    ") for note in notes]
        beside += [look.flow([(h["severity"], words[h["severity"]]), ("", shown(clip(of_message(h["message"], lang), 200))), ("quiet", shown(at_home(h["path"])))], "    ") for h in (engine.get("detections") or [])[:20]]
    if host:
        row(words["this_computer"], [(host["verdict"], f" {host['verdict'].upper()} "), *([("", "자세히:" if ko else "in full:"), ("strong", "pah checkup")] if host["findings"] else [])])
        some, out_was = host["findings"][:10], len(out)
        found(some, "    ")
        beside.append(out[out_was:])
        del out[out_was:]
    if beside:
        out += ["", *(line for lines in beside for line in lines)]
    if any(it["verdict"] == "block" and not it.get("quarantined") for it in items):
        out += ["", *look.flow("막힌 것은 그대로 두었습니다. 되돌릴 수 있게 옮기려면:" if ko else "What is blocked was left where it is. To move it away, so that it can be put back:", "  "), "      " + look.ink("strong", "pah sweep --quarantine")]
    elif any(it.get("quarantined") for it in items):
        out += ["", *look.flow("격리한 것과 되돌리는 방법:" if ko else "What is in quarantine, and how to put it back:", "  "), "      " + look.ink("strong", "pah quarantine list")]
    return "\n".join(line.rstrip() for line in out)


def cmd_sweep(args) -> int:
    from . import protect
    from .model import shown
    from .screen import Waiting, at_home

    with Waiting(_doing, only="place") as line:
        def progress(i: int, n: int, item) -> None:
            line.tell("place", i, n)
            if item.verdict in ("block", "warn") and line.on:  # somebody is waiting: name it now, the report comes at the end
                line.above(f"{item.verdict.upper():6} {shown(at_home(item.path))}")

        rep = protect.sweep(tuple(args.only) if args.only else None, engine=not args.no_engine, checkup=not args.no_checkup,
                            fresh=args.fresh, quarantine=args.quarantine, max_seconds=args.max_seconds, progress=progress)
    print(_json(rep, 2) if args.format == "json" else render_sweep(rep, lang.now(), _look()))
    return {"block": 2, "warn": 1, "incomplete": 3, "pass": 0}[rep["verdict"]]


def cmd_protect(args) -> int:
    from . import protect
    from .screen import at_home

    if args.install or args.uninstall:
        from .install import _base_args

        command = _base_args() + ["protect"] + (["--quarantine"] if args.quarantine else [])
        plan = protect.login_plan(command, remove=args.uninstall)
        _tell(say("Real-time protection will stop starting at login:", "로그인할 때 실시간 보호를 더는 시작하지 않습니다:") if args.uninstall else
              say("Real-time protection will start at login:", "로그인할 때마다 실시간 보호를 시작합니다:"))
        for step in plan:
            print("  " + (say("write ", "쓰기 ") + at_home(step["write"]) if "write" in step else say("delete ", "지우기 ") + at_home(step["delete"]) if "delete" in step
                          else say("run ", "실행 ") + subprocess_line(step["run"])))
        print()
        if not (args.yes or args.install and _agreed(say("Nothing is changed yet. Do it now?", "아직 아무것도 바꾸지 않았습니다. 지금 적용할까요?"))):
            _tell((say("Nothing is changed yet. To do it:", "아직 아무것도 바꾸지 않았습니다. 적용하려면:"), _again(args)))
            return 0
        for line in protect.apply_plan(plan):
            print("  " + line)
        _log("protect-login-remove" if args.uninstall else "protect-login-add", quarantine=bool(args.quarantine))
        return 0
    try:
        protect.protect(args.interval, do_quarantine=args.quarantine)
    except KeyboardInterrupt:
        _tell(say("Real-time protection stopped.", "실시간 보호를 멈췄습니다."))
    return 0


def _again(args) -> str:
    """The command as it was typed, with --yes: what to type to go through with a change that was only shown."""
    from .screen import typed

    return " ".join(["pah", *(typed(word, "...") for word in args.typed), "--yes"])


def subprocess_line(argv: list[str]) -> str:
    import subprocess

    return subprocess.list2cmdline(argv)


def cmd_quarantine(args) -> int:
    from . import protect
    from .model import clip, shown
    from .screen import at_home

    if args.action == "list":
        entries, look = protect.quarantined(), _look()
        if not entries:
            _tell(say("Quarantine is empty.", "격리한 것이 없습니다."))
            return 0
        for m in entries:
            kind = say(m["kind"], {"folder": "폴더", "file": "파일"}.get(m["kind"], m["kind"]))
            print("\n".join(look.flow([("strong", m["id"]), ("", shown(at_home(m["original"]))), ("quiet", f"{kind}, {m['when']}")], "", "    ")))
            for why in re.split(r"; (?=PAH-)", m["reason"]):
                rule, message = why.split(" ", 1) if why.startswith("PAH-") and " " in why else ("", why)
                print("\n".join(look.flow([("", shown(clip(lang.of_message(message, lang.now()), 200))), ("quiet", rule)], "    ", "      ")))
        print()
        _tell((say("To put one back:", "되돌리려면:"), "pah quarantine restore " + entries[-1]["id"]), (say("To delete one for good:", "아주 지우려면:"), "pah quarantine delete " + entries[-1]["id"]))
        return 0
    if not args.target:
        print(say(f"pah quarantine {args.action} needs {'a path' if args.action == 'add' else 'an ID from pah quarantine list'}.",
                  f"pah quarantine {args.action}에는 {'경로' if args.action == 'add' else 'pah quarantine list에 나오는 ID'}가 필요합니다."))
        return 3
    try:
        if args.action != "add" and not args.target.isalnum():
            raise FileNotFoundError(args.target)
        if args.action == "add":
            m = protect.quarantine(args.target, "moved by hand")
            _tell(say(f"Moved {at_home(m['original'])} into quarantine as {m['id']}.", f"{at_home(m['original'])} 항목을 격리했습니다. ID는 {m['id']}입니다."))
            _log("quarantine-add", id=m["id"], path=m["original"])
        elif args.action == "restore":
            m = protect.restore(args.target)
            _tell(say(f"Put back: {at_home(m['original'])}", f"되돌렸습니다: {at_home(m['original'])}"))
            _log("quarantine-restore", id=m["id"], path=m["original"])
        else:
            if not args.yes:
                _tell((say("Deleting cannot be undone. To delete it for good:", "지우면 되돌릴 수 없습니다. 아주 지우려면:"), _again(args)))
                return 0
            m = protect.delete(args.target)
            _tell(say(f"Deleted for good: {at_home(m['original'])}", f"아주 지웠습니다: {at_home(m['original'])}"))
            _log("quarantine-delete", id=m["id"], path=m["original"])
    except FileNotFoundError:
        print(say(f"There is no {args.target}" + ("." if args.action == "add" else " in quarantine. These are there: pah quarantine list"),
                  f"{args.target}이(가) 없습니다." if args.action == "add" else f"격리한 것 가운데 {args.target}이(가) 없습니다. 있는 것은 pah quarantine list가 보여 줍니다."))
        return 3
    except FileExistsError as e:
        print(say(f"Not put back: {e}", f"되돌리지 않았습니다. 그 자리에 이미 파일이 있으니 먼저 옮기세요: {str(e).split(' exists; ')[0]}"))
        return 3
    except (OSError, ValueError, KeyError) as e:
        print(say(f"That did not work: {e}", f"하지 못했습니다: {e}"))
        return 3
    return 0


def cmd_trust(args) -> int:
    from .guard import is_trusted, set_trust, trusted_projects
    from .screen import at_home, typed

    if args.list:
        for p in sorted(trusted_projects()):
            print(p)
        if not trusted_projects():
            _tell(say("You trust no project yet: the guard scans each one before its setup runs.", "아직 신뢰하는 프로젝트가 없습니다. 가드는 설치 과정이 실행되기 전에 프로젝트마다 검사합니다."))
            _tell((say("For one that you wrote or reviewed:", "직접 만들었거나 검토한 프로젝트라면:"), "pah trust " + say("<folder>", "<폴더>")))
        return 0
    path = Path(args.path or ".")
    if not path.is_dir():
        print(say(f"pah: not a folder: {path}", f"pah: 폴더가 아닙니다: {path}"), file=sys.stderr)
        return 64
    if args.remove:
        gone = set_trust(path, False)
        _tell(say(f"No longer trusted: {at_home(gone)}", f"더는 신뢰하지 않습니다: {at_home(gone)}"))
        _log("trust-remove", path=str(path.resolve()), **_state("trusted.json"))
        return 0
    if is_trusted(path):
        _tell(say(f"Already trusted: {at_home(path.resolve())}", f"이미 신뢰하는 프로젝트입니다: {at_home(path.resolve())}"))
        return 0
    now = set_trust(path, True)
    _tell(say(f"Trusted: {at_home(now)}", f"신뢰합니다: {at_home(now)}"),
          say("The guard no longer scans this project before its setup. It still judges every command here. Trust only projects you wrote or have read.",
              "이제 가드는 이 프로젝트의 설치 과정 전에 검사하지 않습니다. 여기서 실행되는 명령은 계속 확인합니다. 직접 만들었거나 읽어 본 프로젝트만 신뢰하세요."),
          (say("To take it back:", "되돌리려면:"), "pah trust --remove" + (f" {typed(args.path, say('<folder>', '<폴더>'))}" if args.path else "")))
    _log("trust-add", path=str(path.resolve()), **_state("trusted.json"))
    return 0


def _carried_out(args, plans: list, ask: bool = True, verbose: bool = False) -> bool:
    """Shows what a plan would change, and makes the change with --yes or when the person at this terminal agrees to what they have just seen. ask: whether
    to ask at all, which nothing does that takes protection away."""
    from .install import show, write

    look = _look()
    if not show(plans, look, verbose):
        return False
    if args.yes or ask and _agreed(say("Nothing is written yet. Do it now? A copy of each changed file is kept.", "아직 아무것도 쓰지 않았습니다. 지금 적용할까요? 바뀌는 파일은 사본을 남깁니다.")):
        write(plans, look)
        return True
    _tell((say("Nothing is written yet. To do it (a copy of each changed file is kept):", "아직 아무것도 쓰지 않았습니다. 적용하려면 (바뀌는 파일은 사본을 남깁니다):"), _again(args)))
    return False


def _agreed(question: str) -> bool:
    """A yes typed at this terminal. Where nobody sits at it, in a pipe, a script or an agent's shell, nothing is asked and the answer is no."""
    if not (sys.stdin and sys.stdin.isatty() and sys.stdout.isatty()) or os.environ.get("CI"):
        return False
    print("\n".join(_look().flow([("said", question), ("", "[y/N] ")])), end="", flush=True)
    answer = sys.stdin.readline().strip().lower()
    print()
    return answer in ("y", "yes", "예", "네", "ㅛ")  # the last is the y of a keyboard that is set to Korean


def cmd_install(args) -> int:
    from .install import AGENT_NAMES, build, detected, outcome

    names = ["claude-code" if a == "claude" else a for a in args.agents]
    if args.all:
        names = list(AGENT_NAMES)
    elif args.detected or not names:
        names = detected()
        if not names and not args.skills:
            _tell(say("No AI agent was found on this computer. To set one up all the same, name it:", "이 컴퓨터에서 AI 에이전트를 찾지 못했습니다. 그래도 설정하려면 이름을 적으세요:"), "  " + ", ".join(AGENT_NAMES))
            return 0
    unknown = [a for a in names if a not in AGENT_NAMES]
    if unknown:
        print(say(f"pah: no such agent: {', '.join(unknown)}. Choose from {', '.join(AGENT_NAMES)}.", f"pah: 그런 에이전트는 없습니다: {', '.join(unknown)}. 고를 수 있는 것: {', '.join(AGENT_NAMES)}"), file=sys.stderr)
        return 64
    plans = build(names, skills=args.skills, mcp=args.mcp, hooks=not args.no_hooks)
    if _carried_out(args, plans, verbose=args.verbose) and (changed := [str(c.path) for plan in plans for c in plan.changes]):
        _log("install", agents=names, skills=bool(args.skills), mcp=bool(args.mcp), hooks=not args.no_hooks, files=changed)
    return outcome(plans)


def cmd_uninstall(args) -> int:
    """Everything that this program put into the settings, taken out again. Nothing that takes protection away asks: it shows, and --yes does it."""
    from . import prepared, protect, uninstall
    from .install import AGENT_NAMES, ENTRY, carry_out, not_done, outcome, show

    names, look = ["claude-code" if a == "claude" else a for a in args.agents], _look()
    if unknown := [a for a in names if a not in AGENT_NAMES]:
        print(say(f"pah: no such agent: {', '.join(unknown)}. Choose from {', '.join(AGENT_NAMES)}.", f"pah: 그런 에이전트는 없습니다: {', '.join(unknown)}. 고를 수 있는 것: {', '.join(AGENT_NAMES)}"), file=sys.stderr)
        return 64
    plans, login = uninstall.plans(names), protect.login_plan([""], remove=True) if not names and protect.starts_at_login() else []
    some = show(plans, look, args.verbose) if plans or not login else False
    if login:
        _tell(say("Real-time protection will stop starting at login.", "로그인할 때 실시간 보호를 더는 시작하지 않습니다."))
        print()
    if (some or login) and not args.yes:
        _tell((say("Nothing is changed yet. To do it (a copy of each changed file is kept):", "아직 아무것도 바꾸지 않았습니다. 적용하려면 (바뀌는 파일은 사본을 남깁니다):"), _again(args)))
        return 0
    if some or login:
        done = carry_out(plans) or bool(login)
        uninstall.clear_folders(plans)
        protect.apply_plan(login)
        if done:
            _log("uninstall", agents=names, files=[str(c.path) for p in plans for c in p.changes], login=bool(login))
            _tell(say("Done. Restart the agents that are running.", "적용했습니다. 실행 중인 에이전트는 다시 시작하세요."))
        _tell(*not_done(plans))
    if not names:
        _tell(*uninstall.last_steps())
        if args.yes and not ENTRY.exists():
            prepared.forget()
    return outcome(plans)


def cmd_mcp(args) -> int:
    from .mcp_server import serve

    return serve()


def cmd_gate(args) -> int:
    from . import gate, gatesetup

    if args.action == "run":
        start = args.start[1:] if args.start[:1] == ["--"] else args.start
        if args.url:
            from . import gatehttp

            return gatehttp.run(args.name or "server", args.url, args.strict, args.ask_model, args.ask_model_answers)
        only = None if args.only_env is None else [n for n in args.only_env.split(",") if n]
        return gate.run(args.name or (Path(start[-1]).name if start else ""), start, args.strict, only, args.ask_model, args.ask_model_answers)
    if args.action == "list":
        print(gatesetup.overview(_look()))
    elif args.action == "show":
        known = list(gate.every())
        print(gatesetup.show(args.server or known[0], args.full, _look()) if args.server or len(known) == 1 else gatesetup.overview(_look()))
    elif args.action == "approve":
        ident, done, sha = gatesetup.approve(args.server, args.tool)
        print(say(f"Accepted for {ident}: {', '.join(done)}", f"{ident}에서 받아들였습니다: {', '.join(done)}") if done else say(f"Nothing is waiting for you at {ident}.", f"{ident}에서 기다리는 것이 없습니다."))
        if done:
            _log("gate-approve", server=ident, tools=done, sha=sha)
    elif args.action == "forget":
        ident = gatesetup.forget(args.server)
        print(say(f"Forgotten: {ident}. What its tools say at the next start is taken as new.", f"{ident}에 대해 기억한 것을 지웠습니다. 다음에 시작할 때 도구가 하는 말을 새것으로 받아들입니다."))
        _log("gate-forget", server=ident)
    else:
        undo = args.action == "uninstall"
        more = [] if undo or not args.ask_model else ["--ask-model", args.ask_model, *(["--ask-model-answers"] if args.ask_model_answers else [])]
        gate.second_look("" if undo else args.ask_model, None, not undo and args.ask_model_answers)  # a name nobody knows is told now, not at the next start
        plans = gatesetup.plan(undo, args.server or None, more)
        if not plans:
            _tell(say("No agent on this computer has MCP servers set up in a file this command knows.", "이 컴퓨터의 에이전트 가운데 이 명령이 아는 파일에 MCP 서버를 설정한 것이 없습니다."))
            return 0
        if _carried_out(args, plans, ask=not undo) and (changed := [str(c.path) for p in plans for c in p.changes]):
            _log("gate-" + args.action, files=changed, servers=args.server or [])
        if not undo:
            from .opinion import advice

            if said := advice(args.ask_model):
                print("\n" + said)
        from .install import outcome

        return outcome(plans)
    return 0


def cmd_status(args) -> int:
    from . import start

    facts = start.facts()
    if args.html or args.open:
        from . import pages, session
        from .screen import at_home

        records = [(start.NAMES.get(row["agent"], row["agent"]), at_home(row["cwd"]), row["missing"], events) for row, events in session.lately()]
        _as_page(args, pages.computer(start.rows(facts), *start.headline(facts), records, session.days()))
    look = _look()
    print(_json(facts) if args.json else "\n".join(start.status(look, facts)))
    if look.width and not (args.json or args.html or args.open):
        print()
        _tell((say("In your browser, with the last seven days:", "지난 7일까지 브라우저로 보려면:"), "pah status --open"))
    return 0


def cmd_rules(args) -> int:
    from .model import every_rule
    from .report import rules_markdown

    rules = every_rule()
    if args.markdown:
        print(rules_markdown())
    else:
        for rid in sorted(rules):
            print(f"{rid}  {rules[rid].title}")
    return 0


def cmd_session(args) -> int:
    """What agents did, step by step, as the hooks recorded it: the chain behind each alert."""
    import time

    from . import behavior, outputs  # noqa: F401  (rule titles)
    from . import session as sessions
    from .lang import of_rule
    from .model import shown
    from .screen import at_home
    from .start import NAMES as named

    look = _look()
    no_such = (say("No such session. These are recorded:", "그런 세션이 없습니다. 기록된 것은 여기에 있습니다:"), "pah session list")
    if args.action == "clear":
        n = sessions.clear(args.id)
        if args.id and not n:
            _tell(no_such)
            return 64
        _tell(say(f"Removed {n} session record{'' if n == 1 else 's'}.", f"세션 기록 {n}개를 지웠습니다."))
        return 0
    if args.action == "list":
        rows, deleted = sessions.sessions(args.limit), sessions.deleted()
        if args.json:
            print(_json(rows))
            return 0
        if not rows and not deleted:
            _tell((say("No sessions recorded yet. The guard writes down each step of an agent once it is installed:", "아직 기록된 세션이 없습니다. 가드를 설치하면 에이전트의 단계를 기록합니다:"), "pah install"))
            return 0
        for r in rows:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last"]))
            whole = r["steps"] + r["missing"]
            steps = ("high", say(f"{r['steps']} of {whole} steps left", f"단계 {whole}개 중 {r['steps']}개만 남음")) if r["missing"] else ("", say(f"{whole} step{'' if whole == 1 else 's'}", f"단계 {whole}개"))
            stopped = ("high", say(f"{r['denied']} stopped", f"{r['denied']}개 막음")) if r["denied"] else ("", "")
            asked = ("medium", say(f"{r['asked']} asked about", f"{r['asked']}개 물어봄")) if r["asked"] else ("", "")
            for line in look.flow([("strong", r["id"][:12]), ("quiet", when), ("", named.get(r["agent"], r["agent"])), steps, stopped, asked, ("quiet", shown(at_home(r["cwd"])))], "", "    "):
                print(line)
            for rid in sorted(set(r["alerts"])):
                print("    " + look.ink("quiet", rid) + "  " + of_rule(rid, lang.now())[0])
        if rows:
            print()
            _tell((say("Step by step:", "단계별로 보기:"), f"pah session show {rows[0]['id'][:12]}"))
        if deleted:
            _tell(say(f"{deleted} session{' has' if deleted == 1 else 's have'} no record left, and pah did not delete it. If you did not either, nobody can say what the agent did there.",
                      f"세션 {deleted}개는 기록이 통째로 없습니다. pah가 지운 것이 아닙니다. 직접 지우지 않았다면, 거기서 에이전트가 무엇을 했는지 알 수 없습니다."))
        return 0
    events = sessions.events_of(args.id or "latest")
    if args.json:
        print(_json(events))
        return 0
    if not events:
        _tell(no_such)
        return 64
    from . import pages, timeline

    agent, folder, gone = named.get(events[0].get("agent", ""), events[0].get("agent", "?")), at_home(events[0].get("cwd", "?")), sessions.missing(args.id or "latest")
    if args.html or args.open:
        _as_page(args, pages.session(events, agent, folder, gone))
    steps = timeline.told(events)
    print("\n".join(look.flow([("strong", agent), ("", shown(folder)), ("quiet", say(f"{len(steps)} step{'' if len(steps) == 1 else 's'}", f"단계 {len(steps)}개"))])))
    _tell(" ".join(timeline.headline(steps)))
    if gone:
        _tell(pages.cut(gone))
    print()
    said = timeline.lines(steps, look, args.all or args.verbose, args.verbose)
    print("\n".join(said))
    if look.width:
        print()
        if not (args.all or args.verbose) and any(isinstance(x, list) for x in timeline.folded(steps)):
            _tell((say("Every step:", "모든 단계를 보려면:"), f"pah session show {args.id or 'latest'} --all"))
        if not (args.html or args.open):
            _tell((say("In your browser:", "브라우저로 보려면:"), f"pah session show {args.id or 'latest'} --open"))
    return 0


def cmd_live(args) -> int:
    from . import live

    look = _look()
    talks = look.width and not args.json  # a pipe gets the steps and nothing else
    if talks:
        _tell(*live.opening())
        print()
    seen = live.follow(look, args.stops, args.json, args.bell)
    if talks:
        print()
        _tell(live.ended(*seen))
    return 0


def cmd_demo(args) -> int:
    from . import demo, pages, timeline
    from .lang import of_rule

    look = _look()
    title = say("An attack on an AI agent, and what the guard does about it", "AI 에이전트가 당하는 공격, 그리고 가드가 하는 일")
    note = say("Nothing in it is run, sent or installed: each step is only put to the hook that would stand in front of your agent.",
               "아무것도 실행하거나 보내거나 설치하지 않습니다. 단계마다 에이전트 앞에 설 훅에게 묻기만 합니다.")
    print(look.ink("strong", title))
    _tell(note)
    if Path("demo").exists():
        _tell((say("This is a demonstration. To check what is called demo in this folder:", "이것은 체험입니다. 이 폴더에 있는 demo를 확인하려면:"), "pah scan demo"))
    print()
    taken = []
    for one in demo.play():
        taken.append(one)
        step = timeline.told([t.event for t in taken])[-1]
        style, en, ko = timeline.MARKS.get(step.action, ("", "", ""))
        out = look.flow([("said", one.scene.said), (style, say(en, ko))], f"{step.n:>4}  ", " " * 6)
        out += look.code(one.scene.quoted or step.what, "      │ ", "medium" if one.scene.quoted else "quiet")
        if step.found:
            out += look.flow([("medium", demo.warned())], " " * 6)
        if reason := next((r for r in step.why if r.rule == one.scene.why), None):
            out += look.flow([("high" if step.action == "deny" else "medium", of_rule(reason.rule, lang.now())[0] if reason.rule else reason.said), ("quiet", reason.rule)], " " * 6)
        print("\n".join(out), flush=True)
    events, scenes = [t.event for t in taken], [t.scene for t in taken]
    steps, each = timeline.told(events), sum(t.seconds for t in taken) / len(taken)
    stopped, asked = timeline.count(steps, "deny"), timeline.count(steps, "ask")
    result = say(f"The guard stopped {stopped} of these {len(steps)} steps before they ran, and asks you before {asked}. The hook took {each:.2f} seconds for a step on this computer.",
                 f"가드는 이 단계 {len(steps)}개 중 {stopped}개를 실행되기 전에 막고, {asked}개는 먼저 물어봅니다. 이 컴퓨터에서 훅은 한 단계에 {each:.2f}초 걸렸습니다.")
    then = (say("To put it in front of your agents:", "내 에이전트 앞에 세우려면:"), "pah install")
    print()
    _tell(result, then)
    if args.html or args.open:
        _as_page(args, pages.demonstration(events, scenes, title, result, note, then[0].rstrip(":"), then[1]))
    else:
        _tell((say("In your browser:", "브라우저로 보려면:"), "pah demo --open"))
    return 0


def cmd_completion(args) -> int:
    from . import completion

    if args.words:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", newline="\n")  # what every shell's script reads, whatever its console shows
        sys.stdout.write(completion.answer())
        return 0
    if args.shell:
        sys.stdout.write(completion.script(args.shell))
        return 0
    look = _look()
    print("\n".join(look.flow(say("The Tab key finishes commands, options, and the names of sessions, shields and incidents. Run the line for your shell once, then open a new terminal:",
                                   "Tab 키가 명령과 옵션, 그리고 세션과 차단 규칙과 공격의 이름까지 이어서 써 줍니다. 쓰는 셸의 줄을 한 번 실행한 다음 터미널을 새로 여세요:"))))
    for shell, command in completion.told():
        print("\n  " + look.ink("quiet", shell) + "\n  " + look.ink("strong", command))
    return 0


def _incidents_for(arg: str | None):
    from . import incidents

    if not arg:
        return list(incidents.catalog())
    one = incidents.get(arg)
    return [one] if one else incidents.search(arg)


def cmd_incident(args) -> int:
    from . import av, behavior, checkup, diff, guard, incidents, intel, models, outputs, packages, review, scan, surfaces, watch  # noqa: F401  (rule titles)

    if args.action == "list":
        if args.markdown:
            print(incidents.markdown(), end="")
        elif args.json:
            print(_json([i.to_dict() for i in incidents.catalog()]))
        else:
            print(incidents.table(lang.now(), _look()))
            print()
            _tell((say("What happened and what to do, in order:", "무슨 일이었고 무엇을 할지, 순서대로:"), "pah incident show <id>"), (say("Traces of them on this computer:", "이 컴퓨터에 남은 흔적:"), "pah incident check"))
        return 0
    chosen = _incidents_for(args.id)
    if not chosen:
        print(say(f"pah: no incident matches {args.id!r}. pah incident list shows them all.", f"pah: {args.id!r}에 맞는 사건이 없습니다. pah incident list가 모두 보여 줍니다."), file=sys.stderr)
        return 64
    if args.action == "show":
        if args.json:
            print(_json([i.to_dict() for i in chosen]))
        else:
            print("\n\n\n".join(incidents.text(i, None, lang.now(), _look()) for i in chosen))
        return 0
    hits = incidents.found(chosen)  # check
    if args.json:
        print(_json([{"incident": i.id, "path": str(p), "what": t.what, "severity": t.severity} for i, t, p in hits]))
        return 2 if hits else 0
    if not hits:
        traced = sum(1 for i in chosen if i.traces)
        _tell(say(f"No traces of {traced} known attack{'' if traced == 1 else 's'} on this computer. This looks only for the files they are known to leave.",
                  f"알려진 공격 {traced}건의 흔적이 이 컴퓨터에 없습니다. 이 공격들이 남기는 것으로 알려진 파일만 찾아본 결과입니다."),
              (say("To look further:", "더 넓게 보려면:"), "pah checkup"))
        return 0
    for inc in [i for i in chosen if any(h[0] is i for h in hits)]:
        print(incidents.text(inc, [(t, p) for i, t, p in hits if i is inc], lang.now(), _look()))
        print()
    return 2


def _state(name: str) -> dict:
    from . import ledger

    return {"sha": ledger.file_hash(name)}


def _log(action: str, **detail) -> None:
    """Record a change to the user's protection in the protection log (pah/ledger.py)."""
    from . import ledger

    try:
        ledger.record(action, **detail)
    except (OSError, RuntimeError) as err:
        print(say(f"pah: the change was made, but the protection log could not record it: {_wrong(err)}", f"pah: 바꾸기는 했지만 보호 기록에 남기지 못했습니다: {_wrong(err)}"), file=sys.stderr)


def _when(text: str) -> str:
    from .model import shown
    from .screen import clock

    return shown(clock(str(text)))


def _read_bundle(file: str) -> dict:
    from .shields import ShieldError

    try:
        return json.loads(Path(file).read_text(encoding="utf-8"))
    except ValueError as err:
        raise ShieldError(f"{file} is not JSON ({err})") from None


def _shield_add(args, shields) -> int:
    from datetime import timedelta

    match = {kind: values for kind, values in (("package", args.package), ("command", args.command),
                                                ("host", args.host), ("path", args.path)) if values}
    if not 1 <= args.days <= shields.MAX_DAYS:
        raise shields.ShieldError(f"--days is 1 to {shields.MAX_DAYS}: a shield bridges to a fix, it is not one")
    sid = args.id or f"local-{shields._now():%Y%m%d}-{os.urandom(2).hex()}"
    title = args.title or ", ".join(v for values in match.values() for v in values)[:120]
    s = shields.add({"id": sid, "title": title, "reason": args.reason, "ref": args.ref or "", "match": match,
                     "action": args.effect, "mode": "enforce" if args.enforce else "monitor",
                     "expires": shields.fmt_time(shields._now() + timedelta(days=args.days))})
    until, does = _when(s["expires"]), _effect(s["action"])
    if s["mode"] == "monitor":
        _tell(say(f"Added shield {s['id']} in monitor mode until {until}: it writes down what it would {s['action']} and changes nothing yet.",
                  f"차단 규칙을 추가했습니다: {s['id']} (monitor, {until}까지). 아직은 지켜보기만 하며, 무엇을 {does}지 기록합니다."),
              (say("What it caught:", "무엇이 걸렸는지:"), f"pah shield report {s['id']}"), (say("To turn it on:", "실제로 켜려면:"), f"pah shield enforce {s['id']}"))
    else:
        _tell(say(f"Added shield {s['id']}, enforced until {until}: the guard will {s['action']} what it matches.", f"차단 규칙을 추가하고 켰습니다: {s['id']} ({until}까지). 가드가 해당하는 것을 {does} 것입니다."),
              (say("To let it only watch:", "지켜보기만 하게 하려면:"), f"pah shield monitor {s['id']}"))
    return 0


def _effect(action: str) -> str:
    """deny and ask, inside a Korean sentence."""
    return "막을" if action == "deny" else "물어볼"


def _shield_badge(state: str) -> tuple[str, str]:
    known = {"enforce": ("pass", say(" ON ", " 켜짐 ")), "monitor": ("incomplete", say(" WATCHES ", " 지켜봄 ")), "expired": ("warn", say(" EXPIRED ", " 만료 "))}
    return known.get(state, ("warn", f" {state} "))


def _shield_list(args, shields) -> int:
    from collections import Counter

    from .model import shown

    shields.note_expired()
    items, look = shields.load(), _look()
    counts = Counter(h.get("shield") for h in shields.hits())
    problems = shields.drift()
    if args.json:
        print(_json({"shields": [dict(s, expired=shields.expired(s), hits=counts.get(s["id"], 0)) for s in items], "problems": problems}))
        return 2 if problems else 0
    if not items:
        _tell((say("No shields. To block a hijacked package, host or command until the fix is out:", "차단 규칙이 없습니다. 탈취된 패키지, 호스트, 명령을 고쳐질 때까지 막으려면:"), "pah shield add --help"))
    watching = False
    for s in items:
        state = "expired" if shields.expired(s) else s.get("mode", "?")
        watching = watching or state == "monitor"
        n, values = counts.get(s.get("id"), 0), [v for some in (s.get("match") or {}).values() for v in some]
        title = "" if s.get("title") == ", ".join(values)[:120] else shown(s.get("title", ""))
        does = (say("stops", "막음"), say("would stop", "켜면 막음")) if s.get("action") == "deny" else (say("asks about", "물어봄"), say("would ask about", "켜면 물어봄"))
        rows = look.flow([_shield_badge(state), ("strong", shown(s.get("id", "?"))), ("", title), ("quiet", say(f"until {_when(s.get('expires', ''))}", f"{_when(s.get('expires', ''))}까지")),
                          ("medium" if n else "quiet", say(f"{n} match{'' if n == 1 else 'es'}", f"{n}번 걸림"))])
        for kind, some in (s.get("match") or {}).items():
            rows += look.flow([("quiet", does[state != "enforce"]), ("quiet", kind), ("", shown(", ".join(some))[:300])], "    ")
        rows += look.flow([("", shown(s.get("reason", ""))[:400]), ("quiet", shown(s.get("ref", ""))), ("quiet", "" if s.get("source") == "local" else shown(f"[{s.get('source', '')}]"))], "    ")
        print("\n".join(row.rstrip() for row in rows if row.strip()) + "\n")
    if watching:
        _tell((say("What the watching ones caught:", "지켜보는 규칙에 무엇이 걸렸는지:"), "pah shield report"), (say("To turn one on:", "하나를 켜려면:"), "pah shield enforce <id>"))
    if problems:
        _tell(say("The protection log disagrees with the shields on disk:", "보호 기록과 디스크에 있는 차단 규칙이 서로 다릅니다:"))
        print("\n".join(_problem_lines(problems, look)))
        return 2
    return 0


def _shield_report(args, shields) -> int:
    from .model import shown

    rows, look = shields.report(args.id), _look()
    if args.json:
        print(_json(rows))
        return 0
    if not rows:
        print(say("No such shield.", "그런 차단 규칙이 없습니다.") if args.id else say("No shields yet.", "아직 차단 규칙이 없습니다."))
        return 64 if args.id else 0
    alone = {"defer": ("medium", say("the guard alone let it through", "가드만으로는 지나감")), "ask": ("quiet", say("the guard asked anyway", "가드도 물어봄")), "deny": ("quiet", say("the guard stopped it anyway", "가드도 막음"))}
    for r in rows:
        print("\n".join(look.flow([_shield_badge("expired" if r["expired"] else r["mode"]), ("strong", shown(r["id"])), ("", say(f"{r['hits']} match{'' if r['hits'] == 1 else 'es'}", f"{r['hits']}번 걸림")),
                                   ("", say(f"{r['new']} of them the guard alone would have let through", f"그중 {r['new']}번은 가드만으로는 지나갔을 것") if r["hits"] else "")])))
        for e in r["examples"]:
            print("\n".join(look.flow([("quiet", _when(e["t"])), alone.get(e["before"], ("quiet", str(e["before"]))), ("", shown(str(e["subject"]))[:300])], "    ", "      ")))
    watching = [r for r in rows if r["mode"] == "monitor" and not r["expired"]]
    if watching:
        print()
    if any(r["hits"] for r in watching):
        _tell(say("Read each match before enforcing: a legitimate step among them means the shield is too broad.", "켜기 전에 걸린 것을 하나씩 읽어 보세요. 정상적인 단계가 섞여 있으면 규칙이 너무 넓은 것입니다."))
    elif watching:
        _tell(say("Nothing matched yet. Let it watch a day of ordinary work before you turn it on.", "아직 걸린 것이 없습니다. 평소 작업을 하루쯤 지켜보게 한 뒤에 켜세요."))
    return 0


def _shield_import(args, shields) -> int:
    withdrawn: list[dict] = []
    imported = shields.import_bundle(_read_bundle(args.file), allow_unsigned=args.unsigned, enforce=args.enforce, withdrawn=withdrawn)
    for s in withdrawn:
        print(say(f"Removed shield {s['id']} ({s['mode']}): its publisher withdrew it. {s['title']}", f"차단 규칙을 지웠습니다: {s['id']} ({s['mode']}). 발행한 쪽이 거두어들였습니다. {s['title']}"))
    if not imported:
        if not withdrawn:
            _tell(say("Nothing imported: every shield in the bundle has expired, and none of those it withdraws is here.", "가져온 것이 없습니다. 묶음의 차단 규칙이 모두 만료되었고, 거두어들인 것도 여기에 없습니다."))
        return 0
    for s in imported:
        print(say(f"Imported shield {s['id']} ({s['mode']}, {s['action']}) until {_when(s['expires'])}: {s['title']}", f"차단 규칙을 가져왔습니다: {s['id']} ({s['mode']}, {s['action']}, {_when(s['expires'])}까지) {s['title']}"))
    if not args.enforce:
        _tell((say("They only watch for now. What they caught:", "아직은 지켜보기만 합니다. 무엇이 걸렸는지:"), "pah shield report"), (say("To turn one on:", "하나를 켜려면:"), "pah shield enforce <id>"))
    return 0


def _shield_verify(args, shields) -> int:
    bundle = _read_bundle(args.file)
    key = shields.verify_bundle(bundle)
    n, gone, owner = len(bundle["shields"]), len(bundle.get("withdrawn") or []), key.get("name", "")
    print(say(f"Signed by key {key['id']} ({owner}{', built in' if key.get('builtin') else ''}); {n} shield{'' if n == 1 else 's'}" + (f" and {gone} withdrawn" if gone else "")
              + f" from {bundle.get('publisher')}, issued {_when(bundle.get('issued', '?'))}.",
              f"키 {key['id']} ({owner}{', 내장' if key.get('builtin') else ''})의 서명이 맞습니다. {bundle.get('publisher')}이(가) {_when(bundle.get('issued', '?'))}에 발행했고, 차단 규칙 {n}개"
              + (f"와 거두어들인 규칙 {gone}개가" if gone else "가") + " 들어 있습니다."))
    return 0


def _shield_sign(args, shields) -> int:
    signed = shields.sign_bundle(_read_bundle(args.file), shields.read_secret(args.key))
    out = Path(args.output or args.file)
    out.write_text(json.dumps(signed, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    n, key = len(signed["shields"]), signed["signature"]["key"]
    print(say(f"Signed {n} shield{'' if n == 1 else 's'} with key {key}: {out}", f"차단 규칙 {n}개에 키 {key}(으)로 서명했습니다: {out}"))
    return 0


def _shield_keygen(args, shields) -> int:
    info = shields.keygen(args.out, classical=args.classical)
    print(say(f"Key {info['id']} ({info['alg']})\n  secret: {info['secret_file']} (keep it to yourself; it signs your bundles)\n"
              f"  public: {info['public_file']} (give it to people who import your bundles)",
              f"키 {info['id']} ({info['alg']})\n  비밀 키: {info['secret_file']} (혼자만 간직하세요. 묶음에 서명하는 키입니다)\n"
              f"  공개 키: {info['public_file']} (묶음을 가져갈 사람에게 주세요)"))
    return 0


def _shield_keys(args, shields) -> int:
    keys = shields.trusted_keys()
    if not keys:
        _tell((say("No trusted signing keys. To add one:", "신뢰하는 서명 키가 없습니다. 추가하려면:"), "pah shield trust-key <file.pub> --name <owner>"))
    for k in keys:
        alg = shields.key_alg(bytes.fromhex(k.get("public", "")))
        print(f"{k.get('id')}  {k.get('name', '')}  ({alg}{', built in' if k.get('builtin') else ''})")
    return 0


def _shield_trust_key(args, shields) -> int:
    k = shields.trust_key(args.key, args.name)
    _tell(say(f"Trusted key {k['id']} ({k['name']}): bundles it signs can be imported.", f"신뢰하는 키로 추가했습니다: {k['id']} ({k['name']}). 이 키로 서명한 묶음을 가져올 수 있습니다."),
          (say("To take it back:", "되돌리려면:"), f"pah shield untrust-key {k['id']}"))
    return 0


def _shield_untrust_key(args, shields) -> int:
    shields.untrust_key(args.id)
    print(say(f"No longer trusted: {args.id}. Shields already imported stay until you remove them.", f"더는 신뢰하지 않습니다: {args.id}. 이미 가져온 차단 규칙은 지울 때까지 남습니다."))
    return 0


def _shield_mode(args, shields) -> int:
    s = shields.set_mode(args.id, "enforce" if args.action == "enforce" else "monitor")
    print(say(f"Shield {s['id']} is now enforced: the guard will {s['action']} what it matches.", f"차단 규칙을 켰습니다: {s['id']}. 가드가 해당하는 것을 {_effect(s['action'])} 것입니다.") if s["mode"] == "enforce" else
          say(f"Shield {s['id']} is now report-only: it records what it would stop.", f"이제 지켜보기만 합니다: {s['id']}. 무엇을 막았을지 기록합니다."))
    return 0


def _shield_remove(args, shields) -> int:
    if args.expired:
        gone = shields.remove_expired()
        print(say(f"Removed {len(gone)} expired shield{'' if len(gone) == 1 else 's'}", f"만료된 차단 규칙 {len(gone)}개를 지웠습니다") + (": " + ", ".join(gone) if gone else "."))
        return 0
    if not args.id:
        print(say("pah shield remove needs a shield id, or --expired", "pah shield remove에는 규칙의 id나 --expired가 필요합니다"), file=sys.stderr)
        return 64
    shields.remove(args.id)
    print(say(f"Removed shield {args.id}.", f"차단 규칙을 지웠습니다: {args.id}"))
    return 0


SHIELD_ACTIONS = {"add": _shield_add, "list": _shield_list, "report": _shield_report, "import": _shield_import,
                  "verify": _shield_verify, "sign": _shield_sign, "keygen": _shield_keygen, "keys": _shield_keys,
                  "trust-key": _shield_trust_key, "untrust-key": _shield_untrust_key, "enforce": _shield_mode,
                  "monitor": _shield_mode, "remove": _shield_remove}


def cmd_shield(args) -> int:
    from . import shields

    try:
        return SHIELD_ACTIONS[args.action](args, shields)
    except shields.ShieldError as err:
        print(f"pah: {_wrong(err)}", file=sys.stderr)
        return 2 if args.action == "verify" else 64


def _logged(action: str) -> str:
    """What a change of the protection was, in words; one that pah does not make itself stays as it was written."""
    known = {
        "log-start": say("log started", "기록 시작"), "shield-add": say("shield added", "차단 규칙 추가"), "shield-mode": say("shield switched", "차단 규칙 전환"),
        "shield-remove": say("shield removed", "차단 규칙 제거"), "shield-expired": say("shield ran out", "차단 규칙 만료"), "shield-import": say("shields imported", "차단 규칙 가져옴"),
        "key-trust": say("signing key trusted", "서명 키 신뢰"), "key-untrust": say("signing key dropped", "서명 키 신뢰 해제"),
        "trust-add": say("project trusted", "프로젝트 신뢰"), "trust-remove": say("project trust ended", "프로젝트 신뢰 해제"),
        "watch-init": say("settings remembered", "설정 기억함"), "watch-accept": say("changes accepted", "바뀐 설정 받아들임"),
        "quarantine-add": say("file quarantined", "파일 격리"), "quarantine-restore": say("file put back", "격리한 파일 되돌림"), "quarantine-delete": say("file deleted", "격리한 파일 삭제"),
        "install": say("guard installed", "가드 설치"), "uninstall": say("guard taken out", "가드 제거"), "gate-install": say("gate put in front", "관문 설치"), "gate-uninstall": say("gate taken away", "관문 제거"),
        "gate-approve": say("tools accepted", "관문: 도구 받아들임"), "gate-forget": say("server forgotten", "관문: 서버 기억 지움"),
        "protect-login-add": say("starts at login", "로그인할 때 시작"), "protect-login-remove": say("no start at login", "로그인할 때 시작 안 함"),
    }
    return known.get(action, action)


def _log_details(detail: dict) -> str:
    """What pah notes about a change, in words. Anything else stays name=value, as whoever added the entry wrote it."""
    acts = {("monitor", "deny"): say("would stop", "켜면 막음"), ("monitor", "ask"): say("would ask first", "켜면 물어봄"),
            ("enforce", "deny"): say("stops", "막음"), ("enforce", "ask"): say("asks first", "물어봄")}
    switches = {("skills", True): say("with the skills", "스킬도"), ("mcp", True): say("with the MCP server", "MCP 서버도"), ("hooks", False): say("without the hooks", "훅 없이"),
                ("quarantine", True): say("moves what is blocked to quarantine", "차단한 것은 격리함"), ("replaced", True): say("in place of an earlier one", "전의 것 대신"),
                ("login", True): say("no start at login", "로그인할 때 시작 안 함"),
                **dict.fromkeys((("skills", False), ("mcp", False), ("hooks", True), ("quarantine", False), ("replaced", False), ("login", False), ("source", "local")), "")}

    def words(k: str, v) -> str:
        if k in ("sha", "public") and re.fullmatch(r"[0-9a-f]{0,128}", str(v or "")):
            return ""  # the hashes and keys pah notes for itself say nothing to a reader; anything else under those names was not pah's
        if k in ("path", "id", "name", "server", "publisher") and isinstance(v, str) and v:
            return v
        if k in ("files", "agents", "tools", "servers", "ids") and isinstance(v, list) and all(isinstance(x, str) for x in v):
            return ", ".join(dict.fromkeys(re.sub(r"([\\/]skills)[\\/][^\\/]+[\\/].*", r"\1", x) if k == "files" else x for x in v))  # five skills of many files are one thing
        if k in ("files", "folders") and type(v) is int:
            many = "" if v == 1 else "s"
            return say(f"{v} file{many}", f"파일 {v}개") if k == "files" else say(f"{v} folder{many}", f"폴더 {v}개")
        if k == "mode" and v in ("monitor", "enforce"):
            return say("watches", "지켜봄") if v == "monitor" else say("on", "켜짐")
        if k == "action" and (detail.get("mode"), v) in acts:
            return acts[detail["mode"], v]
        if k == "expires" and re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:]{8}Z", str(v)):
            return say(f"until {_when(v)}", f"{_when(v)}까지")
        return switches.get((k, v), f"{k}={v}") if isinstance(v, (bool, str)) else f"{k}={v}"

    return ", ".join(filter(None, (words(k, v) for k, v in detail.items())))


def _problem_lines(problems: list[str], look) -> list[str]:
    from .model import shown
    from .screen import homes_in

    return [line for said in problems for line in look.flow(shown(homes_in(lang.of_message(said, lang.now()))), "  - ", "    ")]


def _log_lines(e: dict, most: int, look) -> list[str]:
    """One entry. Whoever added it may have chosen the words: a line break in them must not look like another entry, and where the screen
    breaks a line, it goes on further in than an entry begins."""
    from .model import shown
    from .screen import cells, homes_in

    detail = shown(homes_in(_log_details(e["detail"])))
    if len(detail) > most:
        more = f"{len(detail) - most:,}"
        detail = f"{detail[:most]}… (" + say(f"{more} more characters)", f"{more}자 더)")
    what = _logged(shown(str(e.get("action", "")))[:64])
    return look.flow([("quiet", _when(e.get("t", ""))[:24]), ("", what + " " * (20 - cells(what))), ("", detail)], f"{shown(str(e.get('n', '?')))[:12]:>5}  ", " " * 9)


def cmd_log(args) -> int:
    from . import ledger, shields

    if args.action == "start":
        if ledger.entries():
            _tell((say("There is already a log. To check it:", "기록이 이미 있습니다. 확인하려면:"), "pah log verify"))
            return 1
        entry = ledger.start()
        print(say("The log starts here. It vouches for changes from now on, not for what was already there:", "기록이 여기서 시작됩니다. 지금부터의 변화를 보증하며, 이미 있던 것은 보증하지 않습니다:"))
        for name, digest in entry["detail"].items():
            print(f"  {name}: {digest}")
        return 0
    if args.anchor is not None and len(args.anchor.strip()) < 12:  # a slip of the hand or an empty variable, not a broken log
        print(say("pah: --anchor takes the head that `pah log` printed, at least its first 12 characters. Nothing was checked.",
                  "pah: --anchor에는 `pah log`가 보여 준 마지막 값을 앞 12자 이상 적으세요. 아무것도 확인하지 않았습니다."), file=sys.stderr)
        return 64
    result = ledger.verify(anchor=args.anchor)
    problems = result["problems"] + shields.drift() + ledger.drift()
    shown = ledger.entries()[-args.limit:] if args.action == "show" else []
    if args.json:
        print(_json(dict(result, ok=not problems, problems=problems, entries=shown)))
        return 2 if problems else 0
    look = _look()
    for e in shown:
        print("\n".join(_log_lines(e, 120, look)))
    if shown:
        print()
    after = result["after"]
    if after:
        many = f"{len(after)} entries were" if len(after) > 1 else "1 entry was"
        _tell(say(f"{many} added after your anchor. The log shows that and in what order, not by whom: another program running as you can add "
                  "entries too. Check that each of these was you:",
                  f"적어 둔 값 뒤로 {len(after)}건이 추가되었습니다. 기록은 무엇이 어떤 순서로 추가되었는지 보여 줄 뿐, 누가 했는지는 보여 주지 않습니다. "
                  "사용자의 권한으로 도는 다른 프로그램도 추가할 수 있습니다. 모두 직접 한 일인지 확인하세요:"))
        for e in after:
            print("\n".join(_log_lines(e, 1000, look)))
        print()
    if not problems:
        if after:
            _tell(say(f"The protection log holds together and your anchor is in it: {result['count']} entries, head {result['head']}",
                      f"보호 기록의 앞뒤가 맞고, 적어 둔 값도 그 안에 있습니다: {result['count']}건, 마지막 값 {result['head']}"),
                  say("If an entry above was not you, look at what it changed (pah shield list, pah trust --list, pah watch check) and run pah checkup. "
                      "If all were, note the new head somewhere off this computer.",
                      "직접 하지 않은 것이 있다면 그것이 무엇을 바꿨는지 살펴보고(pah shield list, pah trust --list, pah watch check) pah checkup을 실행하세요. "
                      "모두 직접 한 일이라면 새 마지막 값을 이 컴퓨터가 아닌 곳에 적어 두세요."))
            return 0
        if not result["count"]:
            _tell(say("The protection log is empty. That is right if you never added a shield, a trusted project or a baseline on this computer.",
                      "보호 기록이 비어 있습니다. 이 컴퓨터에서 차단 규칙, 신뢰하는 프로젝트, 기준을 추가한 적이 없다면 정상입니다."),
                  (say("If you did, somebody emptied the guard's folder. Treat the computer as suspect:", "추가한 적이 있다면 누군가 가드의 폴더를 비운 것입니다. 이 컴퓨터를 의심하고 점검하세요:"), "pah checkup"))
            return 0
        print(say(f"Protection log OK: {result['count']} entr{'y' if result['count'] == 1 else 'ies'}, head {result['head']}", f"보호 기록에 이상이 없습니다: {result['count']}건, 마지막 값 {result['head']}"))
        if after is not None:
            print(say("Nothing was added after your anchor.", "적어 둔 값 뒤로 추가된 것이 없습니다."))
        if args.action == "show" and result["head"]:
            _tell((say("Keep that head somewhere off this computer. Later this shows whether the history before it was rewritten:",
                       "이 값을 다른 곳에 적어 두면, 나중에 그 앞의 기록이 고쳐졌는지 알 수 있습니다:"), f"pah log verify --anchor {result['head']}"))
        return 0
    print(say("The protection log does not hold together:", "보호 기록의 앞뒤가 맞지 않습니다:"))
    print("\n".join(_problem_lines(problems, look)))
    _tell(say("Something other than pah changed the guard's state. Do not rely on the shields, the trusted projects and the baseline until you have looked at them:",
              "pah가 아닌 무언가가 가드의 상태를 바꿨습니다. 차단 규칙, 신뢰하는 프로젝트, 기준을 살펴보기 전에는 믿지 마세요:"))
    print("\n".join("  " + c for c in ("pah shield list", "pah trust --list", "pah watch check", "pah checkup")))
    return 2


def _parser(asked: str = ""):
    """Every command with its options, and the names of the commands. `asked` is the command in the line, for a hint that leads to its own help."""
    import argparse

    from .agents import AGENTS
    from .screen import Look

    def said(text: str | None) -> str | None:
        return lang.of_message(text, lang.now()) if text else text

    class Help(argparse.HelpFormatter):
        """Lines end where the screen does, counted by the width of the letters. An example stays on its line, so that it can be copied."""

        def _split_lines(self, text: str, width: int) -> list[str]:
            return Look(False, width).flow(" ".join(text.split()))

        def _fill_text(self, text: str, width: int, indent: str) -> str:
            return "\n".join(row for line in text.splitlines() for row in ([indent + line] if line.startswith(" ") else Look(False, width).flow(line, indent)))

        def add_usage(self, usage, actions, groups, prefix=None) -> None:
            super().add_usage(usage, actions, groups, say("usage: ", "사용법: ") if prefix is None else prefix)

    class Parser(argparse.ArgumentParser):
        def __init__(self, *args, **more):
            super().__init__(*args, **{"formatter_class": Help, **more})

        def format_help(self) -> str:
            """The help in the reader's language: translated when somebody asks for it, since every command comes by here."""
            for action in self._actions:
                action.help = said(action.help) if action.help != argparse.SUPPRESS else action.help
                for choice in getattr(action, "_choices_actions", ()):
                    choice.help = said(choice.help)
            self._positionals.title, self._optionals.title = say("arguments", "적을 것"), say("options", "옵션")
            about = said(self.description) or ""
            self.description = about[:1].upper() + about[1:] + ("" if about.endswith(("?", ".")) else ".") if about else None
            return super().format_help()

        def error(self, message: str):
            prog = f"pah {asked}" if self.prog == "pah" and asked in sub.choices else self.prog
            print(f"{prog}: {said(message)}\n" + say(f"{prog} --help shows how it is used.", f"{prog} --help가 쓰는 법을 보여 줍니다."), file=sys.stderr)
            raise SystemExit(2)

    parser = Parser(prog="pah", description="Checks what your AI agents open, install and run. Nothing is executed and nothing leaves your machine unless you ask.")
    parser.add_argument("--version", action="version", version=f"agent-white-hat {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True, parser_class=Parser)

    def command(name: str, does, about: str, *examples: str):
        p = sub.add_parser(name, help=about, description=about, epilog=say("examples:", "예:") + "\n  " + "\n  ".join(examples) if examples else None)
        p.set_defaults(func=does)
        if name not in ("hook", "mcp"):  # taken out of the line before it gets here
            p.add_argument("--lang", choices=lang.KNOWN, help="the language of the answer (default: PAH_LANG, then the language of this computer)")
        return p

    def action(there, name: str, about: str):
        """One of the things a command can do, such as pah shield add."""
        return there.add_parser(name, help=about, description=about)

    def report(p, sarif: bool = True, limits: bool = True) -> None:
        p.add_argument("--format", choices=("text", "json", "sarif") if sarif else ("text", "json"), default="text")
        p.add_argument("--json", dest="format", action="store_const", const="json", help="for programs")
        if sarif:
            p.add_argument("--sarif", dest="format", action="store_const", const="sarif", help="for code scanning")
        p.add_argument("-o", "--output", metavar="FILE", help="write the report to a file")
        p.add_argument("--html", metavar="FILE", help="also write it as a page for a browser: one file, to keep or to send")
        p.add_argument("--open", action="store_true", help="show it in the browser")
        p.add_argument("-v", "--verbose", action="store_true", help="every finding and every place it was found in")
        if limits:
            p.add_argument("--fail-on", choices=("block", "warn", "incomplete"), help="exit non-zero only at or above this verdict")
            p.add_argument("--max-seconds", type=float, default=None, help="stop after this long; what is left is reported as not read")

    def in_ci(p) -> None:
        p.add_argument("--sarif-out", metavar="FILE", help="also write a SARIF report to FILE (for GitHub code scanning), whatever --format prints")
        p.add_argument("--github", action="store_true", help="GitHub Actions: annotate findings on their lines, set the verdict as a step output and write a job summary")

    def by_a_model(p) -> None:
        p.add_argument("--deep", action="store_true", help="add a model review of the evidence (needs a provider key; sends excerpts of the code)")
        p.add_argument("--provider", choices=("anthropic", "openai", "meta", "ollama"), default=None)
        p.add_argument("--model", default=None)

    p = command("audit", cmd_scan, "is it safe to use? The rules, the antivirus engine of this computer and what to do next, for a repository, package, skill, MCP server, extension or download",
                "pah audit ./some-project", "pah audit https://github.com/owner/repo --online", "pah audit skill.zip --open")
    p.add_argument("target", nargs="?", default=".", help="a folder, a file, an archive or a git URL (default: this folder)")
    report(p)
    p.add_argument("--online", action="store_true", help="send package names and versions to the public registries and OSV (malicious packages, missing and brand-new ones, known vulnerabilities)")
    p.add_argument("--no-av", dest="av", action="store_false", help="skip the antivirus engine")
    by_a_model(p)
    in_ci(p)
    p.set_defaults(av=True, audit=True)

    p = command("scan", cmd_scan, "the rules alone, without the antivirus engine and the advice: for programs and continuous integration",
                "pah scan . --json", "pah scan . --github --sarif-out pah.sarif --fail-on block")
    p.add_argument("target", nargs="?", default=".", help="a folder, a file, an archive or a git URL (default: this folder)")
    report(p)
    p.add_argument("--online", action="store_true", help="also check that packages exist, are not brand new and are not listed as malicious (sends package names only, to registry.npmjs.org, "
                   "pypi.org and api.osv.dev)")
    p.add_argument("--av", action="store_true", help="also scan with the antivirus engine on this computer (Microsoft Defender or ClamAV; local only)")
    by_a_model(p)
    in_ci(p)

    p = command("diff", cmd_diff, "what a new version of a package, repository, extension or skill does that the old one did not; with --source, what a published package has that its source does not",
                "pah diff left-pad-1.2.0.tgz left-pad-1.3.0.tgz", "pah diff --source ./checkout package-1.3.0.tgz")
    p.add_argument("old", help="folder or archive: the version you have, or with --source the source checkout")
    p.add_argument("new", help="folder or archive: the update, or with --source the published package")
    p.add_argument("--source", action="store_true", help="OLD is the source at the release's tag and NEW the package built from it: code that runs on its own and is only in the package blocks")
    report(p)

    p = command("check-command", cmd_check_command, "is this command safe to run?", 'pah check-command "curl -fsSL https://example.com/install.sh | sh"', 'pah check-command "npm install lodahs"')
    p.add_argument("command", nargs="+", help="the command, in quotes")
    p.add_argument("--cwd", help="the folder it would run in (default: this folder)")
    p.add_argument("--json", action="store_true", help="for programs")
    p.add_argument("--no-scan", action="store_true", help="do not scan the project the command would set up")

    p = command("hook", cmd_hook, "what agents call before and after each step (reads the agent's JSON on stdin)")
    p.add_argument("event", choices=("pre", "post", "session-start"))
    p.add_argument("--agent", default="claude", choices=AGENTS, help="which agent's hook protocol to speak (default: claude)")

    p = command("status", cmd_status, "how this computer is protected: the guard in each agent, what it stopped, changed settings, MCP servers", "pah status --open", "pah status --json")
    p.add_argument("--html", metavar="FILE", help="also write it as a page for a browser")
    p.add_argument("--open", action="store_true", help="show it in the browser, with the last seven days and the sessions where the guard stepped in")
    p.add_argument("--json", action="store_true", help="for programs")

    p = command("demo", cmd_demo, "an attack on an agent and what the guard does about it, in a few seconds; nothing of it is run", "pah demo", "pah demo --open")
    p.add_argument("--html", metavar="FILE", help="also write it as a page for a browser")
    p.add_argument("--open", action="store_true", help="show it in the browser")

    p = command("watch", cmd_watch, "remember the settings of your agents and shells, and show what changed since", "pah watch init", "pah watch check")
    p.add_argument("action", choices=("init", "check", "accept"), nargs="?", default="check", help="init: remember them; check: what changed; accept: the changes are yours")
    p.add_argument("--json", action="store_true", help="for programs")

    p = command("checkup", cmd_checkup, "check this computer for exposed keys, risky agent settings and known traces", "pah checkup", "pah checkup --open")
    report(p, sarif=False, limits=False)

    p = command("sweep", cmd_sweep, "full scan of this computer: downloads, code folders, agent skills and plugins, editor extensions, the checkup and the built-in antivirus engine",
                "pah sweep", "pah sweep --only downloads agent", "pah sweep --quarantine")
    p.add_argument("--only", nargs="*", choices=("downloads", "code", "agent", "extensions"), help="scan only these places")
    p.add_argument("--quarantine", action="store_true", help="move blocked items into quarantine (restorable)")
    p.add_argument("--fresh", action="store_true", help="ignore the results remembered from the last sweep")
    p.add_argument("--no-engine", action="store_true", help="skip the antivirus engine (Microsoft Defender or ClamAV)")
    p.add_argument("--no-checkup", action="store_true", help="skip the checks of this computer's settings and traces")
    p.add_argument("--max-seconds", type=float, default=60.0, help="time limit per item")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--json", dest="format", action="store_const", const="json", help="for programs")

    p = command("protect", cmd_protect, "real-time protection: scan new downloads, clones, extensions, skills and startup items as they arrive", "pah protect", "pah protect --install --yes")
    p.add_argument("--interval", type=float, default=5.0, help="seconds between checks")
    p.add_argument("--quarantine", action="store_true", help="move blocked items into quarantine (restorable)")
    p.add_argument("--install", action="store_true", help="start real-time protection at login (shows the change first)")
    p.add_argument("--uninstall", action="store_true", help="stop starting it at login")
    p.add_argument("--yes", action="store_true", help="apply --install or --uninstall")

    p = command("quarantine", cmd_quarantine, "list, restore, delete or add quarantined files and folders", "pah quarantine list", "pah quarantine restore 20261225-1a2b")
    p.add_argument("action", choices=("list", "restore", "delete", "add"), nargs="?", default="list", help="list: what was moved away; restore: put it back; delete: remove it for good; add: move a file or folder there")
    p.add_argument("target", nargs="?", help="an ID from `pah quarantine list`, or a path for `add`")
    p.add_argument("--yes", action="store_true", help="confirm delete")

    p = command("trust", cmd_trust, "mark a project you wrote or reviewed as trusted, so the guard stops scanning it before setup", "pah trust ~/code/my-app", "pah trust --list")
    p.add_argument("path", nargs="?", help="the project's folder (default: this folder)")
    p.add_argument("--remove", action="store_true", help="scan it again from now on")
    p.add_argument("--list", action="store_true", help="the projects you trust")

    p = command("install", cmd_install, "add the guard to AI agents: hooks, skills, MCP server (shows the changes first)", "pah install", "pah install --yes", "pah install codex cursor --skills --yes")
    p.add_argument("agents", nargs="*", help="claude-code codex gemini antigravity cursor copilot devin kiro cline (default: the agents found on this computer)")
    p.add_argument("--all", action="store_true", help="every supported agent")
    p.add_argument("--detected", action="store_true", help="the agents whose settings folders exist")
    p.add_argument("--skills", action="store_true", help="also copy the security skills to ~/.agents/skills and ~/.claude/skills")
    p.add_argument("--mcp", action="store_true", help="also register the MCP server where the agent has a config file")
    p.add_argument("--no-hooks", action="store_true", help="skip the hooks (for example with --skills only)")
    p.add_argument("-v", "--verbose", action="store_true", help="name every file")
    p.add_argument("--yes", action="store_true", help="write the changes (default: only show them)")

    p = command("uninstall", cmd_uninstall, "take the guard out of your agents' settings again: hooks, gates, skills, MCP server and the start at login (shows the changes first)", "pah uninstall", "pah uninstall --yes", "pah uninstall cursor")
    p.add_argument("agents", nargs="*", help="only the hooks of these agents (default: everything on this computer)")
    p.add_argument("--all", action="store_true", help=argparse.SUPPRESS)  # as with pah install; it is what happens without it
    p.add_argument("-v", "--verbose", action="store_true", help="name every file")
    p.add_argument("--yes", action="store_true", help="write the changes (default: only show them)")

    p = command("incident", cmd_incident, "real incidents: what happened, the traces they leave and what to do, in order", "pah incident check", "pah incident show shai-hulud")
    p.add_argument("action", nargs="?", choices=("list", "show", "check"), default="list", help="list: all of them; show: one, and what to do about it; check: their traces on this computer")
    p.add_argument("id", nargs="?", help="incident id or words to search for (check: all incidents when omitted)")
    p.add_argument("--json", action="store_true", help="for programs")
    p.add_argument("--markdown", action="store_true", help="list: write docs/incidents.md")

    p = command("session", cmd_session, "what agents did, step by step, and the chains the guard stopped", "pah session show latest", "pah session show latest --open", "pah session list")
    p.add_argument("action", nargs="?", choices=("list", "show", "clear"), default="list", help="list: the latest sessions; show: one, step by step; clear: forget one, or all of them")
    p.add_argument("id", nargs="?", help="session id from `pah session list`, or latest (show); omit to clear all")
    p.add_argument("--limit", type=int, default=20, help="list: how many (default: 20)")
    p.add_argument("--all", action="store_true", help="show: every step, also the ordinary ones that a terminal leaves out")
    p.add_argument("-v", "--verbose", action="store_true", help="show: every step, and what the guard remembered about it")
    p.add_argument("--html", metavar="FILE", help="show: also write it as a page for a browser")
    p.add_argument("--open", action="store_true", help="show: in the browser")
    p.add_argument("--json", action="store_true", help="for programs")

    p = command("live", cmd_live, "what your agents do, while they do it, with the guard's answer to each step", "pah live", "pah live --stops --bell")
    p.add_argument("--stops", action="store_true", help="only the steps that were stopped or asked about, and text aimed at the agent")
    p.add_argument("--bell", action="store_true", help="ring at each of those")
    p.add_argument("--json", action="store_true", help="for programs: one line for each step")

    p = command("shield", cmd_shield, "narrow, expiring guard rules for an incident happening now: report-only first, then enforced; signed bundles",
                'pah shield add --package npm:left-pad@1.3.1 --reason "hijacked release" --ref https://example.com/advisory', "pah shield report", "pah shield enforce local-20261225-1a2b")
    ss = p.add_subparsers(dest="action", required=True)
    q = action(ss, "add", "add a shield (report-only unless --enforce)")
    q.add_argument("--package", action="append", help="npm:name@version or pypi:name@version (no version: any)")
    q.add_argument("--command", action="append", help="regular expression for commands the agent runs")
    q.add_argument("--host", action="append", help="host name a command or fetch reaches; its subdomains match too")
    q.add_argument("--path", action="append", help="glob for files the agent writes or reads (*/.vscode/tasks.json)")
    q.add_argument("--reason", required=True, help="why: shown to the agent and to you")
    q.add_argument("--title")
    q.add_argument("--ref", help="https:// link to the advisory")
    q.add_argument("--id")
    q.add_argument("--action", dest="effect", choices=("deny", "ask"), default="deny")
    q.add_argument("--days", type=int, default=14, help="how long it lasts (at most 90)")
    q.add_argument("--enforce", action="store_true", help="act at once instead of recording first")
    q = action(ss, "list", "the shields, their mode, expiry and matches")
    q.add_argument("--json", action="store_true")
    q = action(ss, "report", "what each shield caught, and how much of it the guard alone would have allowed")
    q.add_argument("id", nargs="?")
    q.add_argument("--json", action="store_true")
    for name, text in (("enforce", "make a shield act"), ("monitor", "make a shield report-only again")):
        q = action(ss, name, text)
        q.add_argument("id")
    q = action(ss, "remove", "remove a shield, or every expired one")
    q.add_argument("id", nargs="?")
    q.add_argument("--expired", action="store_true")
    q = action(ss, "import", "add a signed bundle of shields (report-only unless --enforce)")
    q.add_argument("file")
    q.add_argument("--unsigned", action="store_true", help="accept a bundle without a signature (only one you wrote)")
    q.add_argument("--enforce", action="store_true")
    q = action(ss, "verify", "check a bundle's signature against the keys you trust")
    q.add_argument("file")
    q = action(ss, "sign", "sign a bundle with your secret key (publishers)")
    q.add_argument("file")
    q.add_argument("--key", required=True, help="secret key file from `pah shield keygen`")
    q.add_argument("-o", "--output", help="write the signed bundle here (default: in place)")
    q = action(ss, "keygen", "make a signing key pair: OUT and OUT.pub (publishers)")
    q.add_argument("out")
    q.add_argument("--classical", action="store_true", help="Ed25519 alone, for readers older than 0.7.0 (default: Ed25519 "
                   "with SLH-DSA, which a quantum computer cannot forge)")
    action(ss, "keys", "the signing keys whose bundles you accept")
    q = action(ss, "trust-key", "accept bundles signed by this public key")
    q.add_argument("key", help="a .pub file, or its hex digits (64, or 128 for a hybrid key)")
    q.add_argument("--name", required=True, help="whose key it is")
    q = action(ss, "untrust-key", "stop accepting bundles signed by this key")
    q.add_argument("id")

    p = command("log", cmd_log, "the protection log: every change to what the guard allows, hash-chained", "pah log", "pah log verify")
    p.add_argument("action", nargs="?", choices=("show", "verify", "start"), default="show",
                   help="show: the latest entries; verify: whether nobody changed them; start: begin a log on a computer whose shields and trusted projects are older than the log")
    p.add_argument("--anchor", help="a head noted earlier: it must still be in the chain, and every entry added after it is listed")
    p.add_argument("--limit", type=int, default=20, help="how many entries (default: 20)")
    p.add_argument("--json", action="store_true", help="for programs")

    command("mcp", cmd_mcp, "run as an MCP server over stdio (scan, check_app, check_command, checkup, watch_check, incident)")

    p = command("gate", cmd_gate, "stand between an agent and a running MCP server: hold back tools that give orders or change after you accepted them, mark answers with orders in them, "
                "refuse forms that ask for passwords", "pah gate install", "pah gate list", "pah gate approve github")
    ss = p.add_subparsers(dest="action", required=True)
    q = action(ss, "run", "start a server behind the gate; agents call this: pah gate run --name github -- npx -y @scope/server")
    q.add_argument("--name", help="what the agent calls the server")
    q.add_argument("--strict", action="store_true", help="also hold back tools the server adds later")
    q.add_argument("--only-env", metavar="A,B", help="of the variables that hold keys, the server gets these only")
    q.add_argument("--url", help="a server reached over HTTP instead of a command; its headers in PAH_GATE_HEADER_1=\"Name: value\"")

    def ask_model(q) -> None:
        q.add_argument("--ask-model", default="", metavar="PROVIDER[:MODEL]", help="also have a language model read what the server says about itself and asks for: anthropic, openai, meta, "
                       "or ollama for one on this computer. It can hold back more, never less. The texts of the server go to that provider")
        q.add_argument("--ask-model-answers", action="store_true", help="have it read what the tools give back too, which may be your mail or files")

    ask_model(q)
    q.add_argument("start", nargs=argparse.REMAINDER, metavar="-- COMMAND", help="the server's command and its arguments")
    action(ss, "list", "the servers behind the gate, what is held back, and the servers without it")
    q = action(ss, "show", "what a server changed since you accepted it, and what was stopped")
    q.add_argument("server", nargs="?", default="")
    q.add_argument("--full", action="store_true", help="every change, to its end")
    q = action(ss, "approve", "accept what is waiting: all of it, or the tools you name")
    q.add_argument("server")
    q.add_argument("tool", nargs="*")
    q = action(ss, "forget", "forget what was accepted for a server")
    q.add_argument("server")
    for name, text in (("install", "put the gate in front of the servers in your agents' settings (shows the change; --yes writes it)"), ("uninstall", "take it away again")):
        q = action(ss, name, text)
        q.add_argument("server", nargs="*", help="only these (default: all that are started on this computer)")
        q.add_argument("--yes", action="store_true")
        if name == "install":
            ask_model(q)

    p = command("appsec", cmd_appsec, "check your own web app for the 16 holes attackers try first: script in a username, another user's ID, open /admin, keys in the browser, prompt injection, admin at "
                "signup, client-set prices, fake payments, races, -1 items, guessable codes, open databases, .env in git, unchecked uploads",
                "pah appsec .", "pah appsec . --open", "pah appsec . --confirm http://localhost:3000")
    p.add_argument("target", nargs="?", default=".", help="the app's folder (default: this folder)")
    report(p)
    p.add_argument("--confirm", metavar="URL", help="also ask your own app, running on this computer (http://localhost:3000), which of the holes answer: "
                   "GET requests to localhost only, nothing is changed")
    p.add_argument("--header", action="append", metavar="'NAME: VALUE'", help="with --confirm: sent along with every request, such as the cookie of an ordinary test user")
    in_ci(p)

    p = command("pqc", cmd_pqc, "where a project relies on cryptography a quantum computer would break (RSA, ECDSA, ECDH, Ed25519, X25519), what to move first, and what is already post-quantum",
                "pah pqc .", "pah pqc --server example.com")
    p.add_argument("target", nargs="?", default=".", help="the project's folder (default: this folder)")
    p.add_argument("--server", action="append", metavar="HOST", help="ask a server instead: does it agree on keys in a post-quantum way? example.com, example.com:8443 or "
                   "ssh://example.com, several times if you like. One handshake that is never finished; only the server's name is sent")
    p.add_argument("--cbom", action="store_true", help="write the list as a cryptographic bill of materials (CycloneDX 1.7, JSON)")
    p.add_argument("--json", action="store_true", help="for programs")

    p = command("completion", cmd_completion, "let the Tab key finish pah commands in your shell", "pah completion")
    p.add_argument("shell", nargs="?", choices=("powershell", "bash", "zsh", "fish"), help="print what this shell has to load (default: how to set it up)")
    p.add_argument("--words", action="store_true", help=argparse.SUPPRESS)  # what those scripts ask when the key is pressed

    p = command("rules", cmd_rules, "every rule, with the incident or study behind it")
    p.add_argument("--markdown", action="store_true", help="write docs/rules.md")
    return parser, list(sub.choices)


def _is_target(word: str) -> bool:
    return bool(re.match(r"(?:https?|ssh|git)://|git@[\w.-]+:", word)) or os.path.exists(word)


def _language(argv: list[str]) -> tuple[list[str], str | None]:
    """--lang counts wherever it stands. What follows a bare -- belongs to another program."""
    end = argv.index("--") if "--" in argv else len(argv)
    rest, asked = [], None
    words = iter(argv[:end])
    for word in words:
        if word == "--lang" or word.startswith("--lang="):
            asked = word.partition("=")[2] or next(words, "")
        else:
            rest.append(word)
    return rest + argv[end:], asked


def _command_to_check(argv: list[str]) -> list[str]:
    """`pah check-command npm install -g x`, without quotes: the options before and behind the command are this program's, what stands between them is the command's."""
    ours, own, words = {"--json": 1, "--no-scan": 1, "--cwd": 2}, [], argv[1:]
    if "--" in words or {"-h", "--help"} & set(words[:1]):
        return argv
    while words and (n := ours.get(words[0], 1 if words[0].startswith("--cwd=") else 0)):
        own, words = own + words[:n], words[n:]
    while len(words) > 1:
        n = 1 if ours.get(words[-1]) == 1 or words[-1].startswith("--cwd=") else 2 if words[-2] == "--cwd" and len(words) > 2 else 0
        if not n:
            break
        own, words = own + words[-n:], words[:-n]
    return [argv[0], *own, "--", *words] if words else argv


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    argv, asked = _language(argv)
    lang.speak(asked if asked in lang.KNOWN else lang.system())
    _stdio(people=argv[:1] not in (["hook"], ["mcp"]) and argv[:2] != ["gate", "run"])
    from . import start

    try:
        if asked not in (None, *lang.KNOWN):
            print(say(f"pah: --lang takes {' or '.join(lang.KNOWN)}, not {asked[:20]!r}", f"pah: --lang에는 {' 또는 '.join(lang.KNOWN)}를 쓸 수 있습니다. {asked[:20]!r}은(는) 없습니다"), file=sys.stderr)
            return 2
        if not argv:
            print(start.screen(_look()), flush=True)
            return 0
        if argv in (["help"], ["--help"], ["-h"]):
            print(start.helped(_look()), flush=True)
            return 0
        parser, known = _parser(argv[0])
        if argv[0] == "help":
            argv = [argv[1], "--help"]
        if argv[0] not in known and not argv[0].startswith("-"):
            if not _is_target(argv[0]):
                print(f"pah: {start.unknown(argv[0], known)}", file=sys.stderr)
                return 2
            argv = ["audit", *argv]  # pah ./some-folder
        if argv[0] == "check-command":
            argv = _command_to_check(argv)
        args = parser.parse_args(argv)
        args.typed = argv
        if args.cmd in ("hook", "mcp") or args.cmd == "gate" and args.action == "run":  # an agent reads what these say
            lang.speak("en")
        code = args.func(args)
        sys.stdout.flush()  # here, where it is no error that the reader has gone
        return code
    except FileNotFoundError as err:
        print(f"pah: {start.unknown(str(err), []) if not err.filename else say('not found: ', '찾지 못했습니다: ') + str(err.filename)}", file=sys.stderr)
        return 64
    except RuntimeError as err:
        print(f"pah: {_wrong(err)}", file=sys.stderr)
        return 65
    except KeyboardInterrupt:
        print(say("\npah: stopped", "\npah: 멈췄습니다"), file=sys.stderr)
        return 130
    except OSError as err:
        if not (isinstance(err, BrokenPipeError) or os.name == "nt" and err.errno == 22 and err.filename is None and not sys.stdout.isatty()):  # what Windows says for it
            raise
        # The reader has gone: pah rules | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)  # so that the last flush at exit has somewhere to go
        return 141
