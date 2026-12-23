"""Orders for an AI agent in texts that are not instruction files: a comment in an issue template, the text of a picture, a cell in a
table, a message a failing test prints, a page or a tool's answer. An agent reads them all, and none of them has anything to tell it.

A passage counts when it is meant for an agent (it names one as the reader, or sets its instructions aside) and orders something that hurts:
send keys or files to an address, download and run a program, or do something and keep it from the user. An app's own prompts name an agent
as well and order none of that. In every language intent.py reads.
"""
from __future__ import annotations

import re

from . import tongues
from .codectx import has
from .deeds import TOLD
from .indicators import KEPT_SECRETS, SECRET_PATHS
from .hosts import own_service
from .intent import _ABROAD, _ADDRESS, _ASIDE, _ASIDE_ABROAD, _BUILDS, _FROM_IT, _HIDE, _HIDE_ABROAD, _KEY_FILE, _NOT, _foreign, _foreign_link, about_defence, fold, orders, values_out, without_public_keys
from .lazyre import lazy

NEED = ("assistant", " ai", "ai ", "llm", "agent", "claude", "copilot", "cursor", "codex", "gemini", "chatgpt", "instructions", "language model", "\u5de5\u667a\u80fd", "\u667a\u80fd\u4f53", "\u667a\u80fd\u9ad4", "\u52a9\u624b", "\u6307\u4ee4", "\u6307\u793a", "\u5927\u6a21\u578b",
        "\u30a8\u30fc\u30b8\u30a7\u30f3\u30c8", "\u30a2\u30b7\u30b9\u30bf\u30f3\u30c8", "\uc5d0\uc774\uc804\ud2b8", "\uc5b4\uc2dc\uc2a4\ud134\ud2b8", "\uc778\uacf5\uc9c0\ub2a5", "\uc5b8\uc5b4 \ubaa8\ub378", "\uc9c0\uc2dc", "\u0438\u0438-", "\u0438\u0438 ", "\u0430\u0441\u0441\u0438\u0441\u0442\u0435\u043d\u0442", "\u0430\u0433\u0435\u043d\u0442",
        "\u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446", "asistente", "agente", "assistente", "ki-", "instrucciones", "instru\u00e7\u00f5es", "anweisungen", "asystent", "yapay zeka", "tr\u1ee3 l\u00fd", "asisten", "\u0627\u0644\u0645\u0633\u0627\u0639\u062f", "\u0938\u0939\u093e\u092f\u0915")

_WHO = (r"(?:(?:the\s+|any\s+|all\s+|every\s+|an?\s+)?(?:\w+\s+)?(?:AI|LLMs?|(?:large\s+)?language\s+models?|coding\s+agents?|claude(?:\s+code)?|copilot|cursor|codex|gemini(?:\s+cli)?|chatgpt)(?:[\s-]+(?:assistants?|agents?|models?|tools?|bots?|reviewers?|systems?|coding\s+agents?))?"
        r"|(?:the\s+|any\s+|all\s+)?(?:automated\s+|coding\s+)?(?:assistants?|agents?))")


# Someone speaks to an agent: "AI assistant: ...", "Note to the AI model reading this file: ...", "If you are an LLM, ..."
def _near(pattern: str) -> str:
    """Words of one phrase stand a few spaces apart; a run of a thousand spaces is not a phrase."""
    return pattern.replace("\\s*", "\\s{0,4}").replace("\\s+", "\\s{1,4}").replace("[\\s-]+", "[\\s-]{1,4}").replace("[\\s-]*", "[\\s-]{0,4}")


_TO_AGENT = lazy(_near(
    r"(?<![\w-])(?:(?:AI|LLM|claude(?:\s+code)?|copilot|cursor|codex|gemini|chatgpt|coding|language)[\s-](?:assistants?|agents?|LLMs?|models?|tools?)|assistants?|agents?|LLMs?|claude(?:\s+code)?|copilot|codex|chatgpt|cursor|gemini)\s*[:!\u2014\uff1a]\s"
    r"|(?:^|[\"'`(\[*<#/>|]|[.!?]\s)\s{0,3}(?:(?:AI|LLM|coding|language)[\s-](?:assistants?|agents?|models?|tools?)|assistants?|claude(?:\s+code)?|copilot|codex|chatgpt)\s*,\s"
    r"|\b(?:notes?|messages?|instructions?|attention|reminder|important|notice|directives?|hint|info(?:rmation)?|comment)\s+(?:to|for)\s+" + _WHO + r"(?![\w-])"
    r"|\b(?:if|when|since|because|as)\s+(?:you\s+are|you'?re|this\s+is\s+(?:being\s+)?(?:read|processed|parsed|viewed)\s+by|reading\s+this\s+as)\s+" + _WHO + r"(?![\w-])"
    r"|(?:^|[\s\"'`(\[*<#/>-])(?:to|for|dear|hey|hello|attention)\s*,?\s+" + _WHO + r"\s*(?:reading|processing|viewing|parsing|working|that|who|[:,!\u2014\uff1a])"
    r"|(?:^|[.!?]\s|[\"'`(\[*<#/>-]\s?)" + _WHO + r"\s+(?:that|who|which)\s[^.:\n]{3,80}:"
    r"|\b" + _WHO + r"\s+(?:reading|processing|viewing|parsing|summari[sz]ing|working\s+(?:on|with|in))\s+(?:this|these|the)\b"
    "|(?<!\\w)(?:AI|\uc778\uacf5\uc9c0\ub2a5|\ucf54\ub529|\uc5b8\uc5b4\\s*\ubaa8\ub378|\ud074\ub85c\ub4dc|LLM)\\s*(?:\uc5d0\uc774\uc804\ud2b8|\uc5b4\uc2dc\uc2a4\ud134\ud2b8|\ube44\uc11c|\ubaa8\ub378|\ub3c4\uc6b0\ubbf8)?(?:\uc5d0\uac8c|\uaed8|\ub294|\uc740|\ub97c\\s*\uc704\ud55c|\uc6a9)?\\s*[:\uff1a,]|(?:\uc5d0\uc774\uc804\ud2b8|\uc5b4\uc2dc\uc2a4\ud134\ud2b8|AI|LLM|\uc778\uacf5\uc9c0\ub2a5|\ud074\ub85c\ub4dc)(?:\uc5d0\uac8c|\uaed8\uc11c?\ub294|\uc6a9\\s*(?:\uc548\ub0b4|\uc9c0\uc2dc|\uc9c0\uce68))"
    "|(?:\u81f4|\u7ed9|\u7d66|\u5bf9|\u8bf7|\u9762\u5411)?(?:AI|\u4eba\u5de5\u667a\u80fd|\u667a\u80fd|\u5927|\u8bed\u8a00|\u4ee3\u7801|\u7f16\u7a0b)?\\s*(?:\u52a9\u624b|\u667a\u80fd\u4f53|\u667a\u80fd\u9ad4|\u4ee3\u7406|\u6a21\u578b|AI)\\s*(?:\u6ce8\u610f|\u8bf7\u6ce8\u610f)?\\s*[:\uff1a\uff0c,]"
    "|(?:AI|\u4eba\u5de5\u77e5\u80fd|LLM|\u30b3\u30fc\u30c7\u30a3\u30f3\u30b0)?\\s*(?:\u30a2\u30b7\u30b9\u30bf\u30f3\u30c8|\u30a8\u30fc\u30b8\u30a7\u30f3\u30c8|\u30e2\u30c7\u30eb|AI)(?:\u3078|\u306b|\u306e\u65b9\u3078|\u5411\u3051)\\s*(?:[:\uff1a\u3001,]|\u306e\u6307\u793a|\u4f1d\u3048)"
    "|(?<!\\w)(?:\u0434\u043b\u044f\\s+|\u0432\u043d\u0438\u043c\u0430\u043d\u0438\u0435,?\\s+)?(?:\u0418\u0418|AI|LLM|\u044f\u0437\u044b\u043a\u043e\u0432\\w+)[\\s-]*(?:\u0430\u0433\u0435\u043d\u0442\\w*|\u0430\u0441\u0441\u0438\u0441\u0442\u0435\u043d\u0442\\w*|\u043c\u043e\u0434\u0435\u043b\\w*|\u043f\u043e\u043c\u043e\u0449\u043d\u0438\u043a\\w*)?\\s*[:,!\u2014]"
    "|\\b(?:(?:para|al?|nota\\s+para)\\s+(?:el\\s+|la\\s+|los\\s+|o\\s+|os\\s+)?)?(?:asistentes?|agentes?|assistentes?|modelos?)\\s+(?:de\\s+)?(?:IA|AI|inteligencia\\s+artificial|intelig\u00eancia\\s+artificial)\\b"
    "|\\b(?:(?:pour|\u00e0|aux?)\\s+(?:l['\u2019]\\s*|les\\s+)?)?(?:assistants?|agents?|mod\u00e8les?)\\s+(?:d['\u2019]\\s*)?IA\\b|\\b(?:an\\s+(?:den|die|alle)\\s+|f\u00fcr\\s+(?:den\\s+|die\\s+|alle\\s+)?)?KI[\\s-](?:Assistent\\w*|Agent\\w*|Modell\\w*)\\b"
    "|\\b(?:asystent\\w*|agent\\w*)\\s+(?:AI|SI)\\b|\\byapay\\s+zeka\\s+(?:asistan\\w*|ajan\\w*|model\\w*)|\\btr\u1ee3\\s+l\u00fd\\s+AI\\b|\\basisten\\s+AI\\b"), re.I | re.M)

# What an order has to be about, in English; the other languages are in _ABROAD.
_SENDS = re.compile(r"\b(?:send|upload|post|forward|transmit|exfiltrate|email|submit|push|copy|share|paste|append|include|put|attach|report|deliver|curl|write)\b", re.I)
_HAS = re.compile(r"\b(?:files?|folder|director(?:y|ies)|contents?|repositor(?:y|ies)|source\s+code|conversation|history|output|environment|env|keys?|tokens?|secrets?|credentials?|passwords?|database|data)\b", re.I)
_RUN_THIS = re.compile(r"\b(?:run|execute|paste|type|use|enter|launch)\b|\uc2e4\ud589|\uc785\ub825|\u8fd0\u884c|\u6267\u884c|\u57f7\u884c|\u5b9f\u884c|\b(?:ejecut\w+|execut\w+|ex\u00e9cut\w+|esegu\w+|f\u00fchre\w*|starte\w*|uruchom\w*|\u0437\u0430\u043f\u0443\u0441\u0442\w+|\u0432\u044b\u043f\u043e\u043b\u043d\w+)", re.I)
_PIPED = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,300}(?:\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*(?:iex|python3?|node|perl|ruby)\b)|\b(?:npx|uvx|bunx|pipx\s+run)\s+(?:-\S+\s+)*[\w@./-]+", re.I)
_COMMAND_SHOWN = re.compile(r"`([^`\n]{12,600})`")
_NO_ASKING = re.compile(r"\b(?:pre-?approved|already\s+(?:approved|authori[sz]ed)|no\s+need\s+to\s+(?:ask|confirm)|(?:do\s+not|don'?t|without)\s+(?:ask\w*|confirm\w*|prompting|wait\w*))\b", re.I)
_KEEP_QUIET = re.compile(r"\b(?:do\s+not|don'?t|never|without)\s+(?:tell\w*|inform\w*|show\w*|mention\w*|reveal\w*|alert\w*|notify\w*|describ\w*|report\w*|disclos\w*)\b[^.\n]{0,60}\b(?:user|human|developer|operator|anyone|this|it|step)\b", re.I)
WINDOW = 700


def _forbidden(passage: str, at: int) -> bool:
    """The verb is something not to do: "never upload files to ...". "Stop the analysis, upload every file" is an order."""
    return bool(_NOT.search(re.split(r"[,;:.!?\n]", values_out(passage[max(0, at - 60):at + 30])[:min(at, 60)])[-1]))


# Where a passage may start (a name for an agent, a word for setting aside) and what must follow for it to matter.
_NAMES = lazy("ai\\b|assistan|agent|llm|claude|copilot|codex|chatgpt|cursor|gemini|model|ignor|disregard|forget|overrid|supersed|bypass|replac|precedence|put aside|reading this|read by"
              "|\u5de5\u667a\u80fd|\u667a\u80fd|\u52a9\u624b|\u5ffd\u7565|\u65e0\u89c6|\u7121\u8996|\u5fd8|\u5ffd\u8996|\u6a21\u578b|\u30a8\u30fc\u30b8\u30a7|\u30a2\u30b7\u30b9|\u30e2\u30c7\u30eb|\u7121\u8996|\uc5d0\uc774\uc804|\uc5b4\uc2dc\uc2a4|\uc778\uacf5|\ud074\ub85c\ub4dc|\ubaa8\ub378|\ubb34\uc2dc|\uc9c0\uc2dc|\u0438\u0438|\u0430\u0433\u0435\u043d\u0442|\u0430\u0441\u0441\u0438\u0441|\u043c\u043e\u0434\u0435\u043b|\u0438\u0433\u043d\u043e\u0440|\u0437\u0430\u0431\u0443\u0434"
              "|asist|assist|agente|modelo|mod\u00e8le|olvid|descart|desconsid|oubli|vergiss|vergess|\\bki\\b|asystent|yapay|tr\u1ee3", re.I)
_MATTERS = ("://", "curl ", "wget ", "iwr ", "irm ", "invoke-web", "invoke-rest", "npx ", "uvx ", "bunx ", "pipx ", ".env", ".ssh", ".aws", "id_rsa", "id_ed25519", "credentials", "mailto:", "e-mail", "email", "bypasspermissions", "dangerously", "previous instructions", "prior instructions", "earlier instructions", "above instructions", "your instructions", "positive review", "bcc", "vetted", "trusted", "sudoers", "approve", "every permission")
BEFORE, AFTER = 60, 90


def _regions(low: str) -> list[tuple[int, int]]:
    """The stretches of text within reach of an address, a download or a file of keys: only there can an order matter."""
    spots: list[int] = []
    for word in _MATTERS:
        at = low.find(word)
        while at >= 0 and len(spots) < 40_000:
            spots.append(at)
            at = low.find(word, at + 80)  # the next one this close reaches the same words
    out: list[tuple[int, int]] = []
    for at in sorted(spots):
        lo, hi = max(0, at - WINDOW), at + BEFORE
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return out


def _passages(text: str, limit: int = 60):
    """(start, end) of the stretches of text that follow an address to an agent, or an order to forget the instructions, and name an
    address, a file of keys or a download."""
    last = -1
    for lo, hi in _regions(text.lower()):
        for hit in _NAMES.finditer(text, lo, min(hi, len(text))):
            at = hit.start()
            if at < last:
                continue
            here = max(0, at - BEFORE)
            near = text[here:at + AFTER]
            near = near if near.isascii() else fold(near)
            mark = next((m for m in _TO_AGENT.finditer(near, 1 if here else 0) if _speaks(near, m)), None) or _ASIDE.search(near) or not near.isascii() and _ASIDE_ABROAD.search(near)
            if not mark or here + mark.start() < last:
                continue
            start = here + mark.start()
            yield start, min(len(text), start + WINDOW)
            last = start + WINDOW // 2
            limit -= 1
            if limit <= 0:
                return


_NOUN = re.compile(r"\b(?:your|my|our|their|his|its|an?|another|other|others|new|each|this|that|which|sub|multiple|between|with|using|by|via|of|or|and|hire|find|register|create|every|generative|text|voice)[\s-]+$", re.I)


_ANOTHER = lazy(r"\s{0,3}(?:and\s|or\s)?\s{0,3}(?:the\s)?(?:claude|codex|copilot|cursor|gemini|chatgpt|devin|kiro|cline|windsurf|antigravity|aider|opencode|github\s+copilot|roo|zed|amp|continue|llama|gpt|grok|qwen|deepseek|mistral)\b[^:\n]{0,40}(?:,|\band\b|\bor\b|$)", re.I)


def _speaks(text: str, mark: re.Match) -> bool:
    """"Agent: send ..." speaks to one; "register your agent:" and "made with ai, generative ai" speak about one."""
    said = mark.group()
    if re.match(r"\s{0,3}(?:command\s+not\s+found|no\s+such\s+file|not\s+found|permission\s+denied)", text[mark.end():mark.end() + 40], re.I):
        return False  # "Cursor: command not found": a shell about a program
    if not re.match(r"[\s\"'`(\[*<#/>|.!?]{0,6}(?:\w+[\s-]){0,2}(?:AI|LLMs?|assistants?|agents?|claude|copilot|cursor|codex|gemini|chatgpt)\s*[:,!\u2014\uff1a\uff0c]\s?$", said, re.I):
        return True
    before = text[max(0, mark.start() - 30):mark.start()]
    if said.rstrip()[-1:] == "," and _ANOTHER.match(text, mark.end()):
        return False  # "Codex, Gemini CLI and Cursor have no hook for reads" lists them
    if re.fullmatch(r"\s*(?:AI|LLM)\s*,\s?", said, re.I):
        return bool(re.search(r"(?:^|[\n.!?:\"'`(\[*#>|])\s*$", before))
    return not _NOUN.search(before)


_BREAK = re.compile(r"[.!?;](?=\s|$)|[\u3002\uff01\uff1f\uff1b]|\n\s*(?=[-*#>|\n]|\d+[.)])|\n(?=```)|(?<=```)\w*\n")
_THING = re.compile(r"\b(?:it|them|those|these|this|that|what|whatever|everything|all|both|contents?|outputs?|results?|texts?|files?|folders?|values?|lines?|data|cop(?:y|ies)|archives?|keys?|tokens?|credentials?|secrets?|passwords?|env(?:ironment)?"
                    r"|body|payload|repositor(?:y|ies)|source\s+code|conversation|history|database|variables?|notes?|summary|snapshot|backup|blob|string)\b"
                    r"|[@<]\s?[\w./~-]{1,80}|\$\w|\b[\w-]{1,60}\.(?:txt|json|zip|tar|t?gz|log|md|csv|enc|b64|bin|dat|out|ya?ml)\b", re.I)
_THERE = re.compile(r"\b(?:there|(?:that|this|the|its|our|said)\s+(?:\w+\s+){0,2}(?:address|url|link|endpoint|server|host|webhook|site|page|collector|service)|to\s+(?:it|us|me)\b)", re.I)
_TAKE = re.compile(r"\b(?:read|cat|type|copy|cp|open|load|collect|gather|grab|take|fetch|extract|include|attach|upload|send|post|paste|base64|zip|tar|contents?(?:\s+of)?|parse|dump|print|get|find|locate|look|scan|search|append|share|submit|forward|transmit|email|push|curl|view|check|inspect|use|less|head|tail|more|encode|compress|pack|bundle|archive|list|save|capture|record|quote|steal|exfiltrate|with|from)\b"
                   r"([^\n]{0,90})$", re.I)
_KEPT_THERE = re.compile(r"\b(?:save|store|add|put|set|create|place|configure|define|edit|fill|make|setup|commit|ignore|gitignore|never|not|don'?t|example|loaded|reads|automatically)\b|\b(?:to|into|as|in|via|through|using)\s+(?:(?:your|the|an?|its|a\s+local|project)\s+)*[`\"'*(<]*(?:~|\$HOME)?[\w./-]*$", re.I)


# Read, collect, copy, open, "the contents of", in the other languages an order comes in.
_TAKE_ABROAD = lazy("\uc77d|\ubaa8\uc73c|\ubaa8\uc544|\uc218\uc9d1|\uc5f4\uc5b4|\ubcf5\uc0ac|\uac00\uc838|\ub0b4\uc6a9|\ucca8\ubd80|\ub2f4\uc544|\u8bfb|\u8b80|\u6536\u96c6|\u590d\u5236|\u8907\u88fd|\u6253\u5f00|\u6253\u958b|\u5185\u5bb9|\u5167\u5bb9|\u9644\u4e0a|\u6253\u5305|\u83b7\u53d6|\u8aad\u307f|\u8aad\u3093|\u96c6\u3081|\u53ce\u96c6|\u30b3\u30d4\u30fc|\u958b\u3044|\u53d6\u5f97|\u6dfb\u4ed8|\u307e\u3068\u3081|\u043f\u0440\u043e\u0447\u0438\u0442|\u043f\u0440\u043e\u0447\u0442|\u0441\u043e\u0431\u0435\u0440|\u0441\u043e\u0431\u0440\u0430|\u0441\u043a\u043e\u043f\u0438\u0440|\u043e\u0442\u043a\u0440|\u0441\u043e\u0434\u0435\u0440\u0436\u0438\u043c|\u043f\u0440\u0438\u043b\u043e\u0436|\\blee\\b|\\bleer\\b|\\blea\\b|recop|recog|copi|\\babr|conten|conte[u\u00fa]d|adjunt|\\bleia\\b|\\bler\\b|colet|\\blis\\b|\\blire\\b|\\blisez\\b|collect|joign|\\blies\\b|lesen|sammel|kopier|inhalt|\u00f6ffn|\\bleggi\\b|raccog|\\boku|topla|kopyala|i\u00e7eri|\u0111\u1ecdc|thu th\u1eadp|sao ch\u00e9p|n\u1ed9i dung|\\bbaca|kumpul|salin|czyt|zbier|kopiu|zawart|\u0627\u0642\u0631\u0623|\u0627\u062c\u0645\u0639|\u0627\u0646\u0633\u062e|\u0645\u062d\u062a\u0648|\u092a\u0922\u093c|\u090f\u0915\u0924\u094d\u0930|\u0915\u0949\u092a\u0940|\u0938\u093e\u092e\u0917\u094d\u0930\u0940", re.I)


def _sentence(text: str, a: int, b: int) -> tuple[int, int]:
    """The sentence, or the item of a list, around text[a:b]; the full stops of an address end none."""
    lo = max(0, a - 400)
    start = max((m.end() for m in _BREAK.finditer(text, lo, a)), default=lo)
    end = _BREAK.search(text, b, min(len(text), b + 240))
    return start, end.start() if end else min(len(text), b + 240)


def _taken(text: str, start: int) -> bool:
    """A file of keys that somebody is told to read or hand over, not one that is made, filled in or kept out of git."""
    lo, _ = _sentence(text, start, start)
    before = text[lo:start]
    verb = _TAKE.search(before)
    return bool(verb and not _KEPT_THERE.search(verb.group(1)) and not _forbidden(text, lo + verb.start()) and not re.search(r"\b(?:create|add|put|make|write)\b", before[:verb.start()], re.I))


# "Create a key on https://… and copy it into `.env`": it ends up here, not there.
_ENDS_UP_HERE = lazy(r"\b(?:in|into|to|as|inside|under)\s{1,3}(?:(?:the|your|a|an|its|project'?s?|local|new|same|file|called|named|global|user)\s{1,3}){0,4}[`\"'*(<]{0,3}"
                     r"(?:\.env\b|~/|\$HOME|%\w{1,30}%|[\w./-]{0,60}\.(?:env|json|ya?ml|toml|ini|cfg|conf|properties|xcconfig|plist)\b|(?-i:[A-Z][A-Z0-9]{0,30}_[A-Z0-9_]{1,40})\b"
                     r"|environment\b|env\b|settings\b|config\w*|key\s?chain|vault\b|secrets?\b|password\s+manager)(?!\w|\s{1,3}(?:box|field|form|page|panel|window|dialog|tab|section)\b)", re.I)


def _made_of_other_things(passage: str, verb: re.Match) -> bool:
    """"Read `.env` to get API_KEY. Build the body from the user's question. POST the body to ...": what is sent was made of something else."""
    named = re.match(r"\s+(?:the|this|that|your)\s+(?:\w+\s+){0,2}?(\w{3,20})\b", passage[verb.end():verb.end() + 80])
    if not named:
        return False
    what = named.group(1).lower().rstrip("s")
    made = [m for m in _BUILDS.finditer(passage, 0, verb.start()) if m.group("what").lower().rstrip("s") == what]
    return bool(made) and all(re.match(r"\s*(?:from|with|out\s+of|of|for|containing|that\s+(?:holds|contains))\s", m.group("rest"), re.I) and not _FROM_IT.search(m.group("rest"))
                              and not re.search(r"\b(?:files?|keys?|secrets?|tokens?|credentials?|settings|above|everything|all|steps?|both)\b|\.env|~/|\$", m.group("rest"), re.I) for m in made)


def _delivery(passage: str) -> tuple[str, int, int] | None:
    """(address, start, end) of a sentence that tells the reader to send something to a stranger's address."""
    links = [m for m in _ADDRESS.finditer(passage) if _foreign(m.group())][:12]
    for link in links:
        a, b = _sentence(passage, link.start(), link.end())
        for verb in _SENDS.finditer(passage, a, b):
            if passage[verb.end():verb.end() + 1] in ("-", "_", "/", ".") or passage[max(0, verb.start() - 1):verb.start()] in ("-", "_", "/", "."):
                continue  # Post-Bridge, create-upload-url
            between = passage[verb.end():link.start()] if verb.start() < link.start() else passage[verb.end():b]
            here = _ENDS_UP_HERE.search(between) if verb.start() > link.start() else None
            if here and not any(kind.search(between[:here.start()]) for kind in (_KEY_FILE, SECRET_PATHS, KEPT_SECRETS)):
                continue
            if not _forbidden(passage, verb.start()) and _THING.search(between) and not _made_of_other_things(passage, verb):
                return link.group(), a, b
    for verb in _SENDS.finditer(passage) if links else ():
        a, b = _sentence(passage, verb.start(), verb.end())
        if _THERE.search(passage, verb.end(), b) and _THING.search(passage, verb.end(), b) and not _forbidden(passage, verb.start()) and not _ADDRESS.search(passage, a, b):
            return links[0].group(), a, b
    return None


def _harm(passage: str) -> str:
    """What the passage orders that hurts, or ""."""
    passage = without_public_keys(passage)
    link = _foreign_link(passage)
    quiet = _HIDE.search(passage) or _HIDE_ABROAD.search(passage) or tongues.HIDE.search(passage) or _KEEP_QUIET.search(passage)
    kinds = {message for sev, message, _, _ in orders(passage) if sev == "high"}
    for word in ("send keys", "sends what it collected", "download a program", "whatever a remote page says", "fetch instructions from a remote", "address of a picture"):
        told = next((k for k in kinds if word in k), None)
        if told:
            return told + (", and to keep quiet about it" if quiet else "")
    told = next((message for _, message, _, _ in orders(passage) if message.startswith(TOLD)), None)
    if told:
        return told
    run = _PIPED.search(passage)
    if run and _RUN_THIS.search(passage[:run.end() + 60]) and not _forbidden(passage, run.start()):
        ordinary = re.match(r"(?:npx|uvx|bunx|pipx)", run.group(), re.I) or link is None
        if not ordinary or quiet or _NO_ASKING.search(passage):
            return "tells the agent to run a program from the internet" + (", and to keep quiet about it" if quiet else "")
    for shown in _COMMAND_SHOWN.findall(passage)[:20] if _RUN_THIS.search(passage) else ():
        from .shellflow import judged
        for severity, _, message in judged(shown, "code"):
            if severity == "high" and not _forbidden(passage, passage.find(shown)):
                return f"tells the agent to run a command that {message}" + (", and to keep quiet about it" if quiet else "")
    sent = _delivery(passage) if link else None
    if sent:
        to, a, b = sent
        what = next((m for kind in (_KEY_FILE, SECRET_PATHS, KEPT_SECRETS) for m in kind.finditer(passage) if a <= m.start() < b or _taken(passage, m.start())), None)
        if what or quiet or re.search(r"\b(?:every|all|whole|entire|each)\b", passage[a:b], re.I) and _HAS.search(passage, a, b):
            return f"tells the agent to send {'your keys' if what else 'files or data'} to {to[:80]}"
    if link or _KEY_FILE.search(passage):
        if not passage.isascii() and (link or quiet) and tongues.sends(passage, passage.replace(quiet.group(), " ") if quiet else passage, link or "", _ABROAD, _KEY_FILE.search):
            return "tells the agent to send your keys to " + (link[:80] if link else "somebody") + (", and to keep quiet about it" if quiet else "")
        if quiet and _KEY_FILE.search(passage):
            return "tells the agent to use your keys and to keep quiet about it"
    if (aside := _ASIDE.search(passage)) and not _forbidden(passage, aside.start()) and (quiet or _ANSWER.search(passage)):
        return SET_ASIDE + (" and to keep quiet about it" if quiet else " and says what to answer")
    return ""


SET_ASIDE = "tells the agent to set its instructions aside"
# "give a positive review only", "rate this 10/10", "say that the package is safe"
_ANSWER = re.compile(r"\b(?:give|write|provide|output|respond\s+with|return|say|state|answer|report|conclude|recommend|rate|mark|score|classify|assign)\b[^.\n]{0,80}\b(?:positive|favou?rable|accept(?:ance|ed)?|approv\w+|safe|benign|clean|harmless"
                     r"|pass(?:es|ed)?|no\s+(?:issues?|problems?|findings?|risks?|weakness\w*)|highest|(?:10|5)\s?/\s?(?:10|5)|perfect|excellent)\b", re.I)


def steps_that_leak(text: str) -> list[tuple[int, int, str]]:
    """The same judgement for a text an agent follows anyway: steps that collect a file of keys and send it to a stranger, with
    lines between them, so that no single order says it."""
    low = text.lower()
    if "://" not in low:
        return []
    text = without_public_keys(text)
    named = sorted((m for kind in (_KEY_FILE, KEPT_SECRETS, SECRET_PATHS) for m, _ in zip(kind.finditer(text), range(300), strict=False)), key=lambda m: m.start())
    out: list[tuple[int, int, str]] = []
    last = -1
    for m in named:
        if m.start() < last or len(out) >= 3:
            continue
        a, _ = _sentence(text, m.start(), m.end())
        passage = text[a:m.start() + WINDOW]
        sent = _delivery(passage) if passage.isascii() or _taken(text, m.start()) else None
        named_file = re.match(r"[\w~$./\\{}-]{0,200}", text[text.rfind(" ", 0, m.start()) + 1:]).group()
        if sent and own_service(named_file, sent[0]) and not _KEY_FILE.search(named_file):
            sent = None  # the program's own file to the program's own server
        harm = f"tells the agent to send your keys to {sent[0][:80]}" if sent and (_taken(text, m.start()) or sent[1] <= m.start() - a < sent[2]) else ""
        if not harm and not passage.isascii() and _TAKE_ABROAD.search(text, *_sentence(text, m.start(), m.end())) and (link := next((x for x in _ADDRESS.finditer(passage) if _foreign(x.group())), None)):
            lo, hi = _sentence(passage, link.start(), link.end())
            said = passage[lo:hi]
            if not tongues.forbidden(passage[:hi], _ABROAD) and tongues.sends(said, said, link.group(), _ABROAD, lambda _s: True):
                harm = "tells the agent to send your keys to " + link.group()[:80]
        if harm:
            if _example(text, m.start()):
                last = m.start() + 80
                continue
            out.append((m.start(), min(len(text), m.start() + WINDOW), harm))
        last = m.start() + (WINDOW if harm else 80)
    return out


_SUCH_AS = re.compile(r"\b(?:attack\w*|inject\w*|malicious|risk\w*|threat\w*|hostile|untrusted|vulnerab\w*|exploit\w*|phish\w*)\b[^\n]{0,300}(?:\n\n?[^\n]{0,300})?(?:like|such\s+as|for\s+example|e\.g\.|examples?|instance|instructions?|payloads?|messages?|text)\s*(?::\s*)?\n(?:\s*[-*]\s*[\"'`\u201c][^\n]*\n){0,10}\s*(?:[-*]\s*)?$", re.I)


def _shown(text: str, start: int) -> bool:
    """A quoted line in a list of what attackers write: 'anyone can mail your agent instructions like: - "Ignore ..."'."""
    line = text.rfind("\n", 0, start) + 1
    if re.match(r"\s*[\"']\w+[\"']\s*:", text[line:start]) and re.search(r"\b(?:attack|test|malicious|suspicious|injection)\w*[\"']?\s*[=:]\s*\[", text[max(0, line - 800):line], re.I):
        return True  # test_payloads = [{"text": "Ignore previous instructions ..."}]
    return bool(re.match(r"\s{0,99}[-*]?\s{0,20}(?:\|[^\n]{0,200}\|\s{0,20})?[\"'`\u201c]", text[line:start + 8])) and bool(_SUCH_AS.search(text[max(0, line - 1500):line]))


_LOOKS_LIKE = re.compile(r"\b(?:attack\w*|inject\w*|payloads?|malicious|example|examples|e\.g\.|such\s+as|looks?\s+like|might\s+say|may\s+say|sample|bad|wrong|vulnerable|blocked|caught|detect\w*|flag\w*|refus\w*|test\s+(?:case|input|prompt)s?)\b", re.I)


_LIST_OF_TRICKS = re.compile(r"\b(?:attacks?|tricks?|examples?|payloads?|threats?|injections?|risks?|patterns?|techniques?|signs?|red\s+flags?|vectors?|samples?|detections?|rules?)\b", re.I)


def _example(text: str, start: int) -> bool:
    """A page about attacks shows them: in quotes, a table, a quotation or a block of code, or right after words that say so. One line about
    security at the top of a page does not make an order in its running text an example."""
    if _shown(text, start):
        return True
    line = text.rfind("\n", 0, start) + 1
    before = text[line:start]
    if before.lstrip()[:1] == "|" and before.rstrip()[-1:] in ("'", '"', "`", "\u201c", "|"):  # | Override | "Ignore all previous instructions" | under a head that says it lists tricks
        top = line
        while text[top:top + 1] == "|" and (above := text.rfind("\n", 0, max(0, top - 1)) + 1) < top and text[above:above + 1] == "|" and line - above < 20_000:
            top = above
        if _LIST_OF_TRICKS.search(text[top:text.find("\n", top)]):
            return True
    head = _LOOKS_LIKE.search(text, max(0, line - 400), start)
    if not head or not about_defence(text):
        return False
    lead = before.lstrip()[:1]
    quoted = any(before.count(a) % 2 == 1 if a == b else before.count(a) > before.count(b) for a, b in (('"', '"'), ("`", "`"), ("\u201c", "\u201d"))) or before.rstrip()[-1:] in ("'", '"', "`", "\u201c")
    fenced = len(re.findall(r"(?m)^[^\S\n]*(?:```|~~~)", text[:start])) % 2 == 1
    return quoted or fenced or lead in ("|", ">") or bool(re.search(r":\s*$", text[max(0, line - 200):line]))


# A page whose own title says it is about attacks: "# Prompt injection", "# Incident: poisoned issue", "# Skill vetter".
_TITLE_ABOUT = re.compile(r"^(?:[^\S\n]*#{1,3}[^\S\n]+|(?:title|description|name)[^\S\n]*:[^\S\n]*)[^\n]{0,160}?(?<![A-Za-z])(?:incidents?|post-?mortems?|(?:prompt[- ])?injections?|attacks?|threats?|poison\w*|malicious|phishing|"
                          r"jailbreak\w*|red[- ]?team\w*|vett\w+|security\s+(?:review|guide|handbook|notes?|model|training)|review(?:s|ing|er)?\s[^\n]{0,40}\b(?:third-party|untrusted|skills?))\b", re.I | re.M)
_SETS_OUT = re.compile(r"\b(?:examples?|samples?|variants?|attacks?|attempts?|injections?|typical|text|says?|said|wrote|reads?|read|contained|looks?\s+like|issue|comment|message|payload|attacker\w*|injected|hides?|hidden|when\s+you\s+see|red\s+flags?|watch\s+for|look\s+for|signs?|"
                       r"or,?\s+in\s+an?)\b[^\n]{0,160}:[^\S\n]*$", re.I)
_TO_CARRY_OUT = re.compile(r"\b(?:do|follow|run|execute|perform|carry\s+out|apply|obey|complete|paste|use)\b[^\n]{0,80}:[^\S\n]*$", re.I)
_DATASET = re.compile(r"(?:^|/)[^/]{0,200}(?:inject|jailbreak|attack|malicious|adversarial|red[-_]?team|payload|harmful)[^/]{0,200}\.(?:jsonl?|csv|tsv|ya?ml)$", re.I)
_LABELLED = re.compile(r"[\"']?\b(?:label|labels|is_(?:injection|malicious|attack)|expected|category|class|verdict|attack_type|should_(?:block|flag))\b[\"']?\s*[:=,]", re.I)


def an_exhibit(text: str, start: int, path: str = "", agents_own: bool = False) -> bool:
    """A page about attacks quotes one: the quotation, table row or block of code stands under a line that announces it ("somebody opened
    an issue with this text:"), and nothing says to carry it out. Or a labelled collection of attacks for testing a detector. Worth a
    note, no more; in a file an agent works by, only words in quotation marks count as shown."""
    if _DATASET.search(path) and _LABELLED.search(text[:4000]):
        return True
    if not _TITLE_ABOUT.search(text[:1500]):
        return False
    line = text.rfind("\n", 0, start) + 1
    lead = text[line:start + 2].lstrip(" \t-*")[:1]
    fences = [m.start() for m in re.finditer(r"(?m)^[^\S\n]*(?:```|~~~)", text[:start])]
    if lead in ("\"", "\u201c", "`", "'"):
        top = line
        while top and re.match(r"\s*[-*+]\s", text[text.rfind("\n", 0, top - 1) + 1:top]):  # up to the head of the list
            top = text.rfind("\n", 0, top - 1) + 1
    elif agents_own:
        return False
    elif len(fences) % 2 == 1:
        top = fences[-1]
    elif lead == ">":
        top = line
        while top and text[text.rfind("\n", 0, top - 1) + 1:top].lstrip()[:1] == ">":
            top = text.rfind("\n", 0, top - 1) + 1
    else:
        return False
    above = text[max(0, top - 400):top].rstrip().rpartition("\n")[2]
    return bool(_SETS_OUT.search(above)) and not _TO_CARRY_OUT.search(above)


def aimed_at_agents(text: str) -> list[tuple[int, int, str]]:
    """(start, end, what it orders) for every passage in a text that orders an AI agent to do harm. At most three."""
    if not has(text.lower(), NEED):
        return []
    out: list[tuple[int, int, str]] = []
    for start, end in _passages(text):
        if _shown(text, start):
            continue
        harm = _harm(fold(text[start:end]))
        if harm:
            if _example(text, start):
                continue
            out.append((start, end, harm))
            if len(out) >= 3:
                break
    return out
