"""What a report says, and in which order. The terminal (report.py) and the page (page.py) both draw this.

A person wants to know: may I use it, what decided that, what do I do now. So the verdict comes first, then the findings that decided it,
each rule explained once with the places it was found in, then what runs on its own, then small things in one line each. Names, paths
and quoted lines come from whoever wrote the checked files: they pass through shown() here, once, for every way of drawing them.
"""
from __future__ import annotations

import re
from functools import cache

from .lang import of_message, of_rule, of_trigger
from .model import Finding, Report, rank, shown
from .plaindata import dataclass, field
from .screen import at_home, typed

SAID = {
    "en": {
        "scan": {
            "block": ("BLOCK", "Do not open, install or run this with an agent until the findings below are explained."),
            "warn": ("WARN", "Look at the findings below before you let an agent set this up."),
            "pass": ("PASS", "Nothing that runs on its own looks dangerous."),
            "incomplete": ("INCOMPLETE", "Parts of it could not be read, so this is not a clean result."),
        },
        "computer": {
            "block": ("ACT", "Fix the serious findings below."),
            "warn": ("REVIEW", "Look at the findings below."),
            "pass": ("OK", "No problems found."),
            "incomplete": ("INCOMPLETE", "Some checks could not run."),
        },
        "app": {
            "block": ("FIX", "An attacker can use the holes below. Fix them before you ship."),
            "warn": ("REVIEW", "Check the findings below before you ship."),
            "pass": ("PASS", "None of the 16 checks found a hole. That is not a full security review."),
            "incomplete": ("INCOMPLETE", "Parts of it could not be read, so this is not a clean result."),
        },
    },
    "ko": {
        "scan": {
            "block": ("BLOCK", "아래 항목이 설명되기 전에는 에이전트로 열거나 설치하거나 실행하지 마세요."),
            "warn": ("WARN", "에이전트에게 설치를 맡기기 전에 아래 항목을 확인하세요."),
            "pass": ("PASS", "저절로 실행되는 것 중에 위험해 보이는 것은 없습니다."),
            "incomplete": ("INCOMPLETE", "일부를 읽지 못했으므로 깨끗하다는 결과가 아닙니다."),
        },
        "computer": {
            "block": ("조치 필요", "아래의 심각한 항목을 처리하세요."),
            "warn": ("확인 필요", "아래 항목을 살펴보세요."),
            "pass": ("양호", "문제를 찾지 못했습니다."),
            "incomplete": ("불완전", "일부 점검을 실행하지 못했습니다."),
        },
        "app": {
            "block": ("수정 필요", "공격자가 아래 구멍을 이용할 수 있습니다. 출시하기 전에 고치세요."),
            "warn": ("확인 필요", "출시하기 전에 아래 항목을 확인하세요."),
            "pass": ("통과", "16가지 점검에서 구멍을 찾지 못했습니다. 전체 보안 검토를 대신하지는 않습니다."),
            "incomplete": ("불완전", "일부를 읽지 못했으므로 깨끗하다는 결과가 아닙니다."),
        },
    },
}
WORDS = {
    "en": {
        "critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info",
        "decided": {"scan": "What decided it", "app": "Holes to fix", "computer": "Fix these first"},
        "look": {"scan": "Look at these", "app": "Check these", "computer": "Look at these"},
        "also": "Also worth a look", "small": "Small things, no reason to stop on their own", "starts": "Runs on its own, without anybody reading it",
        "why": "Why", "fix": "Fix", "review": "Deep review by a model", "unread": "Could not be read", "beside": "Also checked",
        "left_out": "Left out (installed or built on this computer, not part of the project)", "next": "What to do now",
        "antivirus": "Antivirus", "dependencies": "Known vulnerabilities", "this_computer": "This computer", "more_flag": "-v shows every place",
    },
    "ko": {
        "critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "info": "참고",
        "decided": {"scan": "이 판정의 근거", "app": "고칠 구멍", "computer": "먼저 고칠 것"},
        "look": {"scan": "확인할 것", "app": "확인할 것", "computer": "확인할 것"},
        "also": "함께 확인할 것", "small": "작은 것. 이것만으로 멈출 이유는 아닙니다", "starts": "아무도 읽지 않아도 저절로 실행되는 것",
        "why": "이유", "fix": "할 일", "review": "모델의 심층 검토", "unread": "읽지 못한 것", "beside": "함께 확인한 것",
        "left_out": "읽지 않은 폴더 (이 컴퓨터에서 설치하거나 빌드한 것으로, 프로젝트에 들어 있지 않음)", "next": "이제 할 일",
        "antivirus": "백신", "dependencies": "알려진 취약점", "this_computer": "이 컴퓨터", "more_flag": "-v를 붙이면 모든 곳을 보여 줍니다",
    },
}


@dataclass
class Place:
    where: str
    message: str = ""
    evidence: str = ""
    marked: bool = False  # the line that decided the verdict: one in a report


@dataclass
class Group:
    """Everything one rule found that weighs about the same: what blocks (high and critical), what is worth a look, small things."""

    severity: str
    rule: str
    title: str
    why: str
    fix: str
    places: list[Place] = field(default_factory=list)


@dataclass
class Start:
    """What runs without being read, grouped by what it is and when it runs."""

    kind: str
    trigger: str
    places: list[Place] = field(default_factory=list)


@dataclass
class Row:
    """A line of a section: a word in a colour, a name, what is said about it, and what it is read from."""

    name: str = ""
    said: str = ""
    quoted: str = ""
    mark: tuple[str, str] = ("", "")  # (style, word)

    def __post_init__(self):  # a running app and a new version of a package say what they like
        self.name, self.said, self.quoted, self.mark = shown(self.name), shown(self.said), shown(self.quoted), (self.mark[0], shown(self.mark[1]))


@dataclass
class Section:
    """What only some checks have to tell: the changes between two versions, the answers of a running app."""

    title: str
    intro: str = ""
    rows: list[Row] = field(default_factory=list)
    end: str = ""
    again: str = ""  # what to type to do the same once more

    def __post_init__(self):
        self.title, self.intro, self.end = shown(self.title), shown(self.intro), shown(self.end)


@dataclass
class Outline:
    lang: str
    subject: str
    verdict: str
    label: str
    sentence: str
    target: str
    found: str
    decided: list[Group]
    also: list[Group]
    small: list[Group]
    starts: list[Start]
    review: tuple[str, list[str]] | None
    beside: list[tuple[str, str]]
    left_out: list[str]
    unread: list[str]
    seconds: float
    files: int

    @property
    def words(self) -> dict:
        return WORDS[self.lang]

    @property
    def heading(self) -> str:
        """What the findings that decided the verdict are called."""
        return self.words["decided" if self.verdict == "block" else "look"][self.subject]


def counted(n: int, one: str, more: str = "") -> str:
    return f"{n:,} {one if n == 1 else more or one + 's'}"


def _found(report: Report, lang: str, subject: str) -> str:
    """"1 critical, 2 high in 14 files"."""
    counts: dict[str, int] = {}
    for f in report.sorted_findings():
        counts[f.severity] = counts.get(f.severity, 0) + 1
    words, files = WORDS[lang], report.stats.get("files", 0)
    if lang == "ko":
        listed = ", ".join(f"{words[sev]} {n:,}" for sev, n in counts.items())
        place = "" if subject == "computer" else f"파일 {files:,}개에서 "
        return place + (listed or "발견 없음")
    listed = ", ".join(f"{n:,} {words[sev]}" for sev, n in counts.items()) or "nothing found"
    return listed + ("" if subject == "computer" else f" in {counted(files, 'file')}")


def _groups(findings: list[Finding], lang: str, home: bool = False) -> list[Group]:
    """Findings by rule, the worst first and among equals the ones in code that runs on its own."""
    order: dict[tuple[bool, str, str], list[Finding]] = {}
    for f in sorted(findings, key=lambda f: (-rank(f.severity), f.context != "autoexec", not f.evidence)):
        blocks = rank(f.severity) >= rank("high")
        order.setdefault((blocks, "" if blocks else f.severity, f.rule), []).append(f)
    out, where, said = [], at_home if home else str, cache(lambda message: shown(of_message(message, lang)))
    for (_, _, ident), some in order.items():
        title, why, fix = of_rule(ident, lang)
        out.append(Group(some[0].severity, ident, title, why, fix, [
            Place(shown(where(f"{f.path}:{f.line}" if f.line else f.path)), said(f.message), shown(f.evidence)) for f in some]))
    return out


def _starts(report: Report, lang: str) -> list[Start]:
    by: dict[tuple[str, str], Start] = {}

    @cache  # the same few words, once for each script of a large project
    def said(kind: str, trigger: str) -> tuple[str, str]:
        known = of_message(kind, lang)
        return shown(known if known != kind else of_trigger(kind, lang)), shown(of_trigger(trigger, lang))

    for s in report.surfaces:
        kind, trigger = said(s.kind, s.trigger)
        start = by.setdefault((kind, trigger), Start(kind, trigger))
        start.places.append(Place(shown(f"{s.path}:{s.line}" if s.line else s.path), evidence=shown(s.command)))
    return list(by.values())


def _review(report: Report) -> tuple[str, list[str]] | None:
    r = report.review
    if not r:
        return None
    head = shown(f"{r.get('provider')}/{r.get('model')}: {r.get('status')} — {r.get('verdict', '')}")
    lines = [f"{shown(str(c.get('file')))}:{c.get('line')}  {shown(str(c.get('claim')))}" for c in (r.get("claims") or [])[:8]]
    return head, lines + ([shown(str(r["summary"]))] if r.get("summary") else [])


def engine_said(av: dict, lang: str, none: str) -> tuple[str, list[str]]:
    """One line about the antivirus engine of this computer, and what kept it from finishing. "Nothing found" is said only of an engine
    that read everything. none: the line for a computer without one."""
    ko, engines, hits = lang == "ko", ", ".join(av.get("engines") or []), av.get("detections") or 0
    notes = [shown(of_message(p, lang)) for p in dict.fromkeys(map(str, av.get("problems") or []))][:5]
    hits = hits if isinstance(hits, int) else len(hits)
    if not engines:
        return none, []
    if hits:
        return f"{engines}: " + (f"{hits}건 탐지" if ko else counted(hits, "detection")), notes
    return f"{engines}: " + (("확인을 마치지 못했습니다" if ko else "could not finish") if notes else "탐지 없음" if ko else "nothing found"), notes


def _beside(report: Report, lang: str) -> list[tuple[str, str]]:
    """What was asked besides the rules: the antivirus engine of this computer, and the list of known vulnerabilities."""
    words, out, ko = WORDS[lang], [], lang == "ko"
    if av := report.stats.get("antivirus"):
        said, notes = engine_said(av, lang, "이 컴퓨터에 없어서 확인하지 못했습니다 (Windows는 Microsoft Defender, 그 밖에는 ClamAV)" if ko else
                                  "none on this computer (Microsoft Defender on Windows, ClamAV elsewhere)")
        out += [(words["antivirus"], said), *(("", note) for note in notes)]
    if deps := report.stats.get("dependencies"):
        n, bad = deps.get("pinned_versions", 0), deps.get("vulnerable", 0)
        out.append((words["dependencies"], shown(of_message(str(deps["problem"]), lang)) if deps.get("problem") else
                    f"버전이 정해진 패키지 {n:,}개를 OSV에 물었고, {bad:,}개에 알려진 취약점이 있습니다" if ko else f"asked OSV about {counted(n, 'pinned version')}, {bad:,} with known vulnerabilities"))
    return out


def outline(report: Report, lang: str = "en", subject: str = "scan", verbose: bool = False) -> Outline:
    lang = lang if lang in WORDS else "en"
    label, sentence = SAID[lang][subject][report.verdict]
    groups = _groups([f for f in report.findings if verbose or rank(f.severity) >= rank("low")], lang, subject == "computer")
    serious = [g for g in groups if rank(g.severity) >= rank("high")]
    medium = [g for g in groups if g.severity == "medium"]
    decided, also = (serious, medium) if serious else (medium, [])
    if mark := next((p for g in decided for p in g.places if p.evidence), None):
        mark.marked = True
    target = WORDS[lang]["this_computer"] if subject == "computer" else shown(" -> ".join(at_home(x) for x in report.target.split(" -> ")))
    return Outline(lang, subject, report.verdict, label, sentence, target, _found(report, lang, subject), decided, also,
                   [g for g in groups if rank(g.severity) < rank("medium")], _starts(report, lang), _review(report), _beside(report, lang),
                   [shown(x) for x in report.stats.get("left_out") or []], [shown(of_message(x, lang)) for x in report.incomplete],
                   report.stats.get("seconds", 0), report.stats.get("files", 0))


def next_steps(report: Report, lang: str = "en", subject: str = "scan", sections: tuple[Section, ...] = ()) -> list[tuple[str, str]]:
    """(what to do, the command for it or nothing), in order."""
    again = next((s.again for s in sections if s.again), "")
    compared = report.stats.get("diff")  # of two versions, the new one is the one to look at further
    ko, verdict = lang == "ko", report.verdict
    target = typed(shown(compared["new"] if compared else report.target), "<폴더>" if ko else "<folder>")
    out: list[tuple[str, str]] = []

    def step(en: str, kor: str, command: str = "") -> None:
        out.append((kor if ko else en, command))

    if subject == "app":
        if report.findings:
            step("Fix each finding at its line, then check again:", "각 항목이 가리키는 줄을 고친 뒤 다시 확인하세요:", f"pah appsec {target}{again}")
            if not again:
                step("If the app runs on this computer with test data, ask it which of the holes really answer:",
                     "앱이 이 컴퓨터에서 시험용 데이터로 돌고 있다면, 어느 구멍이 정말 열려 있는지 직접 물어볼 수 있습니다:", f"pah appsec {target} --confirm http://localhost:3000")
        step("These checks read the code only. For hosting settings, dependencies and the rules of your business, ask your agent to follow the app-security skill.",
             "이 점검은 코드만 읽습니다. 호스팅 설정, 의존성, 업무 규칙은 에이전트에게 app-security 스킬을 따르게 하세요.")
        return out
    if subject == "computer":
        for name in dict.fromkeys(m.group(1) for f in report.findings if (m := re.search(r"pah incident show ([\w-]{1,80})$", f.message))):
            step("A known attack left its traces here. Take its steps in this order:", "알려진 공격이 흔적을 남겼습니다. 이 순서대로 처리하세요:", f"pah incident show {name}")
        if any(f.rule == "PAH-H001" for f in report.findings):
            step("Keys in plain files: revoke each one at its provider and make a new one, then keep the new one in the password store of your system. A new password does not stop a stolen token.",
                 "파일에 그대로 적힌 키: 발급한 곳에서 하나씩 폐기하고 새로 만든 뒤, 새 키는 운영체제의 자격 증명 저장소나 비밀번호 관리자에 두세요. 비밀번호를 바꿔도 훔친 토큰은 멈추지 않습니다.")
        step("Downloads, code folders, skills and extensions are not part of this check. To go through them:",
             "내려받은 파일, 코드 폴더, 스킬, 확장은 이 점검에 들어 있지 않습니다. 그것까지 보려면:", "pah sweep")
        return out
    if verdict == "block":
        step("To learn what the code really does, ask your agent to follow the malware-audit skill. It reads and never runs.",
             "코드가 실제로 무엇을 하는지 알고 싶으면 에이전트에게 malware-audit 스킬을 따르라고 하세요. 읽기만 하고 실행하지 않습니다.")
        step("If any of it already ran on this computer, look for traces of known attacks:", "이미 이 컴퓨터에서 실행했다면 알려진 공격의 흔적부터 찾으세요:", "pah incident check")
    elif verdict == "warn":
        step("Go on only if each finding above has a good reason and you trust the source. If you are not sure, use a throwaway virtual machine or container.",
             "위 항목마다 납득할 이유가 있고 출처를 믿을 수 있을 때만 진행하세요. 확실하지 않으면 버려도 되는 가상 머신이나 컨테이너를 쓰세요.")
    elif verdict == "incomplete":
        if any("time limit" in x for x in report.incomplete):
            step("The time ran out before everything was read. Give the check more of it:", "모두 읽기 전에 시간이 다 되었습니다. 시간을 늘려 다시 실행하세요:", f"pah audit {target} --max-seconds 600")
        if not all("time limit" in x for x in report.incomplete):
            step("Nobody knows yet what is in the files named above. Unpack them into an empty folder and check that folder, or do without them.",
                 "위에 적힌 파일에 무엇이 들어 있는지는 아직 알 수 없습니다. 빈 폴더에 풀어 그 폴더를 검사하거나, 쓰지 마세요.")
    else:
        step("Nothing here is known to be malicious. That is no proof that it is safe.", "알려진 악성코드는 없습니다. 다만 안전하다는 증명은 아닙니다.")
    if "dependencies" not in report.stats:
        step("Packages were not looked up. This asks the public registries and OSV about malicious, missing, brand-new and vulnerable versions, and sends them package names and versions:",
             "패키지는 온라인으로 확인하지 않았습니다. 아래 명령은 공개 레지스트리와 OSV에 악성, 존재하지 않는, 갓 올라온, 취약한 버전이 있는지 묻고, 패키지 이름과 버전을 보냅니다:", f"pah audit {target} --online")
    return out
