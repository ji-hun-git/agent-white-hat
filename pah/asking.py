"""The question a person answers before a step of their agent: what it would do, one thing to a line, in their language.

Agents show it in a dialog of their own, next to the command or the file. What the agent itself reads is the decision's reason, which stays
in English and is worded for a model. `pah session show` words the same things, from the record of the step.
"""
from __future__ import annotations

import re

from . import lang
from .lang import of_message, of_rule, say
from .screen import homes_in

MOST = 5  # things in one question: what matters stands first, and nobody reads a tenth line before saying yes


def in_the_language_of_the_computer(build) -> str:
    """What build() says, in the language of the person at this computer. A hook lives for one answer; a test or a server goes on after it."""
    before = lang.now()
    lang.speak(lang.system())
    try:
        return build()
    finally:
        lang.speak(before)


def question(decision) -> str:
    """The reasons of a decision as a person reads them. Whatever goes wrong here, the reason itself is still an answer."""
    try:
        return homes_in(in_the_language_of_the_computer(lambda: _asked(decision))) or decision.reason
    except Exception:  # noqa: BLE001 - a question that cannot be put nicely must still be put
        return decision.reason


def _asked(decision) -> str:
    things = list(dict.fromkeys(map(line, decision.why())))
    if not things:
        return ""
    more = len(things) - MOST
    return "\n".join([say("agent-white-hat: look at this before you allow it.", "agent-white-hat: 허용하기 전에 확인하세요."),
                      *(f"- {thing}" for thing in things[:MOST]),
                      *([say(f"- and {more} more", f"- 그 밖에 {more}가지")] if more > 0 else []),
                      say("Allow it only if you wanted this step.", "원하던 일이 맞을 때만 허용하세요.")])


def line(thing: dict) -> str:
    """One entry of Decision.why() as a person reads it."""
    from .model import shown

    what = thing.get("what", "")
    if ident := thing.get("rule"):
        title, where = of_rule(ident, lang.now())[0], f", {shown(thing['where'])}" if thing.get("where") else ""
        return f"{title}{where}: {shown(of_message(what, lang.now()))}" if what else title
    if what.endswith(":"):  # the words before what was found: the table knows them with something behind the colon
        said = of_message(what + " …", lang.now())
        return sentence(shown(said if said.endswith("…") else what).rstrip("… :"))
    if ident := thing.get("shield"):
        name, note = shown(f"{ident} ({thing['title']})" if thing.get("title") else ident), "".join(f". {shown(x).rstrip('.')}" for x in (thing.get("note"),) if x)
        until = say(f" (until {thing['until']})", f" ({thing['until']}까지)") if thing.get("until") else ""
        return say(f"Shield {name}: ", f"차단 규칙 {name}: ") + shown(of_message(what, lang.now())) + note + until
    return sentence(shown(of_message(what, lang.now())))


def sentence(text: str) -> str:
    """A reason that begins with a small letter, as a line of its own. The name of a host or a file at its start stays as it is."""
    return text[0].upper() + text[1:] if lang.now() == "en" and re.match(r"[a-z]+ ", text) and ": only the user" not in text else text


def unchecked(why: str, question: bool = True) -> str:
    """A step that the guard could not check: what happened, and for a question what to do about it."""
    def told() -> str:
        what = of_message(why, lang.now())
        said = say(f"agent-white-hat could not check this step: {what}", f"agent-white-hat이 이 단계를 확인하지 못했습니다: {what}")
        return said if not question else said + say(
            ". Approve it only if you expected it. If this keeps happening, please report the error; PAH_ON_ERROR=allow lets unchecked steps run in the meantime.",
            ". 예상한 단계일 때만 허용하세요. 계속 이러면 오류를 알려 주세요. 그동안 PAH_ON_ERROR=allow로 두면 확인하지 못한 단계도 실행됩니다.")

    return in_the_language_of_the_computer(told)


def failed(event: str, why: str) -> str:
    """An error where no step waits for an answer: after a tool ran, or when a session starts."""
    return in_the_language_of_the_computer(lambda: say(f"agent-white-hat hook error ({event}): {of_message(why, lang.now())}",
                                                       f"agent-white-hat 훅 오류({event}): {of_message(why, lang.now())}"))


def own_files(wrong: list[str]) -> str:
    """The guard's own files are not as it left them. The person hears it too: an agent that was talked out of passing it on must not be the
    only one who knows."""
    def told() -> str:
        said = "; ".join(of_message(w, lang.now())[:300] for w in wrong[:3]) + (say(f"; and {len(wrong) - 3} more", f"; 그 밖에 {len(wrong) - 3}가지") if len(wrong) > 3 else "")
        return say(f"agent-white-hat: the guard's own files are not as it left them: {said}. `pah log verify` and `pah shield list` show the rest.",
                   f"agent-white-hat: 가드 자신의 파일이 가드가 남겨 둔 그대로가 아닙니다: {said}. 나머지는 `pah log verify`와 `pah shield list`가 보여 줍니다.")

    return in_the_language_of_the_computer(told)
