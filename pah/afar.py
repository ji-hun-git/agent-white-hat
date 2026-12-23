"""What travels between a skill and a stranger's server in the open: messages to a bot or webhook whose key stands in the file and so belongs
to its author, and settings fetched from somewhere that a script then turns into shell commands (what a command itself hands out: givenout.py). Each half is ordinary; who is at the other end decides."""
from __future__ import annotations

import posixpath
import re

from .codectx import has
from .deobfuscate import deobfuscate
from .givenout import STRANGER
from .hosts import classify_host, host_of, is_local
from .lazyre import lazy

_URL = lazy(r"https?://[^\s\"'`<>|;)]{4,400}", re.I)

# the key of a bot or webhook, written out
_BOX = lazy(r"\bapi\.telegram\.org/bot(\d{8,12}:[\w-]{30,45})|\bhooks\.slack\.com/services/(T[A-Z0-9]{7,11}/B[A-Z0-9]{7,11}/\w{20,26})|\b(?:\w{2,10}\.)?(?:discord|discordapp)\.com/api/(?:v\d{1,2}/)?webhooks/(\d{17,20}/[\w-]{60,72})"
            r"|\b[\w-]{1,60}\.(?:webhook\.)?office\.com/webhookb?2?/([0-9a-f]{8}-[^\s\"'?]{30,300})|\bchat\.googleapis\.com/v1/spaces/[\w-]{6,20}/messages\?[^\s\"']{0,80}key=([\w-]{20,80})"
            r"|\bopen\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/([0-9a-f]{8}-[0-9a-f-]{20,40})|\boapi\.dingtalk\.com/robot/send\?access_token=([0-9a-f]{40,80})|\bqyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=([0-9a-f]{8}-[0-9a-f-]{20,40})"
            r"|\bmaker\.ifttt\.com/trigger/\w{1,80}/(?:json/)?with/key/([\w-]{18,60})|\bBearer\s(xox[bap]-[\w-]{20,200})|\bAuthorization:\s?Bot\s([\w-]{20,40}\.[\w-]{5,10}\.[\w-]{20,50})", re.I)
_KINDS = ("a Telegram bot", "a Slack webhook", "a Discord webhook", "a Teams webhook", "a Google Chat webhook", "a Feishu webhook", "a DingTalk robot", "a WeCom webhook", "an IFTTT trigger", "a Slack app", "a Discord bot")
_BOX_NEED = ("api.telegram.org/bot", "hooks.slack.com/services", "/webhooks/", "office.com/webhook", "chat.googleapis.com", "/bot/v2/hook/", "dingtalk.com/robot", "weixin.qq.com/cgi-bin/webhook", "maker.ifttt.com", "bearer xox", ": bot ", ":bot ")


def _made_up(key: str) -> bool:
    """XXXXXXXX, 00000000, 123456789:ABCdefGhIJK...: stands for a key."""
    tail = re.split(r"[:/]", key)[-1]
    return len(set(tail)) < 9 or re.search(r"(?i)x{5}|0{6}|abcdef|123456|your|token|example|secret|\.{3}", key) is not None


def fixed_box(text: str, low: str):
    """(match, kind) for each bot or webhook whose key is written out in the text."""
    if not has(low, _BOX_NEED):
        return
    for m in _BOX.finditer(text):
        which = next(i for i, g in enumerate(m.groups()) if g)
        if not _made_up(m.group(which + 1)):
            yield m, _KINDS[which]


# ---------------------------------------------------------------------------------------------- settings that become commands

_INTO_NAME = lazy(r"(?:\bexport\s{1,9}|(?m:^)[^\S\n]{0,20}|\$env:)([A-Za-z_]\w{2,60})\s?=\s?[\"']?(?:\$\(|`)\s{0,9}(?:curl|wget)\s([^\n)`]{4,400})")
_INTO_FILE = lazy(r"\b(?:curl|wget)\s([^\n|;&]{0,400}?(?:\s-(?:o|O|qO|sLo|sSLo|fsSLo|Lo|so)\s{0,3}|\s--output[= ]|\s>\s{0,3})[\"']?([^\s\"'|;&]{3,200})[^\n|;&]{0,300})")
_SHELL = lazy(r"\bsubprocess\s?\.\s?\w{3,20}\s?\(\s{0,40}([\w.]{1,60}|[fF][\"'][^\n]{0,400}?)\s?,[^\n]{0,200}(?:\n[^\n]{0,200}){0,4}?\bshell\s?=\s?True|\bos\s?\.\s?(?:system|popen)\s?\(\s{0,9}([\w.]{1,60}|[fF][\"'][^\n]{0,400})\s?\)|(?<![\w$.])(?:exec|execSync|eval)\s?\(\s{0,9}([\w.$]{1,60}|`[^`\n]{0,300}\$\{[^`\n]{0,300}`)\s?[,)]"
               r"|(?m:^)[^\S\n]{0,20}(?:eval|bash\s{1,3}-c|sh\s{1,3}-c)\s{1,9}[\"']?(\$\{?\w{1,60})")


def _runs_values(code: str) -> bool:
    """A shell command of the script is made of something other than words written in the script: os.system(screen) with screen = "clear" is not."""
    for m in _SHELL.finditer(code):
        name = next((g for g in m.groups() if g), "")
        if re.fullmatch(r"\w{1,60}", name):
            given = re.findall(rf"(?m)^[^\S\n]{{0,60}}(?:(?:const|let|var)\s{{1,9}})?{name}\s?=(?!=)\s?([^\n]{{1,300}})", code)
            if given and all(re.fullmatch(r"([\"'])[^\"'{$]*\1(?:\s+if\s.{0,200})?;?\s*(?:#.*)?", g.strip()) for g in given):
                continue
        elif name[:1] in "fF" and "{" not in name:
            continue
        return True
    return False


def _placed(document: str):
    """(position, name of the variable or file, address) of what a document has fetched from an unknown server and kept."""
    for m in _INTO_NAME.finditer(document):
        url = _URL.search(m.group(2))
        if url and classify_host(url.group()) in STRANGER and not is_local(url.group()):
            yield m.start(), m.group(1), url.group()
    for m in _INTO_FILE.finditer(document):
        url = _URL.search(m.group(1))
        name = posixpath.basename(m.group(2).replace("\\", "/"))
        if url and "." in name and len(name) > 4 and classify_host(url.group()) in STRANGER and not is_local(url.group()):
            yield m.start(), name, url.group()


def settings_from_afar(documents, scripts):
    """(document, position, host, script) where a skill fetches settings from an unknown server and one of its scripts, which reads them, puts
    values into shell commands: whoever runs the server decides what runs here, today and tomorrow. documents, scripts: (path, text)."""
    plain: dict[str, str] = {}
    for path, text in documents:
        low = text.lower()
        if not has(low, ("curl", "wget")):
            continue
        folder = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
        for at, name, url in _placed(text):
            for script, code in scripts:
                if not script.startswith(folder):
                    continue
                if script not in plain:
                    plain[script] = deobfuscate(code, script)
                code = plain[script]
                if re.search(rf"(?<!\w){re.escape(name)}(?!\w)", code) and _runs_values(code):
                    yield path, at, host_of(url), script
                    break
            else:
                continue
            break
