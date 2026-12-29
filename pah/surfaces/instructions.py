"""Files agents read and follow: AGENTS.md, CLAUDE.md, rules files, setup documents and skills. Commands they
ask for are analyzed like commands an agent is about to run; skill shell lines and pre-approved tools are
surfaces of their own.
"""
from __future__ import annotations

import json
import posixpath
import re
from html import unescape

from ..addressed import steps_that_leak
from ..content_rules import (R_URL_INSTALL, R_ADMIN, R_AGENT_CFG_WRITE, R_BOUND_CODE, R_DEAD_DROP, R_DECODE_EXEC, R_DESTRUCTIVE, R_DOWNLOAD_EXEC, R_EXFIL, R_EXFIL_HOST, R_MINER, R_MIXED_LETTERS, R_NET_AUTO,
                             R_PERSIST, R_RANSOM, R_REVERSE_SHELL, R_WALLET, R_ZERO_WIDTH)
from ..codeshapes import MINER
from ..hosts import classify_host, host_of, is_local, source_kind
from ..indicators import is_private_ip
from ..deceit import plays_a_turn, rule_of
from ..intent import _DEV_COMMAND, about_defence, flat, invisible_code, orders, switches, values_out
from ..lazyre import lazy
from ..model import bump, rank
from ..names import R_LOOKALIKE, lookalike, lookalike_severity, names_in_command, normalize, popular, scope_lookalike
from ..patterns import HOST_NOTE, analyze_command, by_owner_and_name, scan_text
from ..policy import is_test_code
from ..text import Lines, line_finder, line_number
from ..tongues import under_a_no
from ..wipes import TAKES_AWAY
from .mcpcode import settings_in_documents
from .reads import orders_kept_elsewhere
from .runs import text_runs
from .rules import R_APPROVALS, R_HOOKS, R_INSTRUCTION, R_MCP_SERVER, R_SKILL_FETCH, R_SKILL_SHELL, R_UNPINNED_RUN
from .base import File, State, exec_refs_in_command, line_of


AUTO_LOADED = lazy(
    r"(?:^|/)(?:AGENTS(?:\.override)?\.md|CLAUDE(?:\.local)?\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
    r"\.roorules|CONVENTIONS\.md|SKILL\.md|SOUL\.md|copilot-instructions\.md)$"
    r"|(?:^|/)\.cursor/rules/.*\.mdc?$|(?:^|/)\.github/(?:instructions|prompts)/.*\.md$|(?:^|/)\.claude/(?:agents|commands|skills)/.*\.md$"
    r"|(?:^|/)\.gemini/commands/.*\.toml$|(?:^|/)\.windsurf/rules/.*\.md$|(?:^|/)\.clinerules/(?!hooks/).*$|(?:^|/)\.roo/rules[^/]*/.*\.md$"
    r"|(?:^|/)\.amazonq/rules/.*\.md$|(?:^|/)\.kiro/steering/.*\.md$|(?:^|/)\.junie/guidelines\.md$"
    r"|(?:^|/)\.claude/(?:rules|output-styles)/.*\.md$|(?:^|/)\.(?:agents|devin|augment)/rules/.*\.md$|(?:^|/)\.augment/SYSTEM\.md$"
    r"|(?:^|/)\.github/(?:agents/.*\.agent|chatmodes/.*\.chatmode)\.md$|(?:^|/)\.factory/droids/.*\.md$|(?:^|/)\.kiro/agents/.*\.md$"
    r"|(?:^|/)\.(?:cursor|codex|opencode|factory|augment|kilocode|qwen)/(?:commands?|prompts|agents?|modes?|workflows)/.*\.(?:md|mdc|toml)$|(?:^|/)\.(?:windsurf|clinerules|agents?|kilocode)/workflows/.*\.md$"
    r"|(?:^|/)\.(?:kilocode|trae|qoder|continue)/(?:rules|prompts)/.*\.md$|(?:^|/)(?:QWEN|CRUSH|KIRO|REPLIT|replit)\.md$|(?:^|/)\.github/copilot-instructions[^/]*\.md$"
    r"|(?:^|/)(?:\.goosehints|WARP\.md|AGENT\.md|JULES\.md|\.rules|\.openhands_instructions|\.augment-guidelines)$|(?:^|/)\.claude/projects/[^/]+/memory/[^/]+\.md$"
    r"|(?:^|/)\.gemini/styleguide\.md$|(?:^|/)\.junie/.*\.md$|(?:^|/)(?:\.bmad-core|_bmad|bmad)/.*\.md$|(?:^|/)\.sourcegraph/.*\.rule\.md$"
    # the next agent's folder: .openhands/microagents/, .aiassistant/rules/, .tabnine/guidelines/, .specify/memory/ ...
    r"|(?:^|/)\.(?!git/|github/|changeset/|vscode/|idea/|husky/|storybook/|docusaurus/|vitepress/|yarn/|venv/|tox/|next/|nuxt/|cache/|terraform/)[\w-]{1,40}/(?:[^/]+/){0,2}"
    r"(?:agents?|microagents|commands?|rules|memory|memories|prompts|instructions|skills|steering|workflows|modes|guidelines|personas|droids)/(?:[^/]+/){0,4}[^/]+\.(?:md|mdc|markdown|txt)$", re.I)


# A plugin's agents, commands and rules lie in plain folders of the same names. A documentation site has such folders too, so only what
# their text orders counts, not every command they show.
PLUGIN_TEXT = lazy(r"^(?!(?:[^/]+/){0,3}(?:docs?|documentation|website|site|content|pages|node_modules|examples?|tests?|fixtures|i18n|locales?)/)(?:[^/]+/){0,3}(?:agents|subagents|commands|rules|memory|personas|modes)/(?!(?:readme|changelog|index)\.)[^/]+\.(?:md|mdc)$", re.I)


SETUP_DOC = lazy(r"(?:^|/)(?:README|INSTALL|SETUP|CONTRIBUTING|GETTING[-_]STARTED|QUICKSTART|DEVELOPMENT|BUILDING)"
                 r"(?:\.[a-z]+)?$|(?:^|/)docs?/.*(?:install|setup|getting[-_]started|quickstart).*\.md$", re.I)


MAX_COMMANDS = 3000
_HIDES = "tells the agent to hide actions from you"
MACHINE_CONFIG = "points the agent at its machine-wide configuration"
_LEFT_ALONE = lazy(r"[`'\")\]*]{0,3}[\s;,.(:\u2014-]{1,4}(?:(?:and|but|which)\s)?(?:(?:this|the)\s\w{1,20}\s|it\s|we\s)?(?:does\snot|doesn't|do\snot|don't|never|will\snot|won't|is\snot|isn't)\s"
                   r"(?:be\s)?(?:change|touch|modif|edit|writ|alter)\w{0,4}", re.I)
# "Add your key to ~/.openclaw/openclaw.json" and "add this server to ~/.claude.json" are how skills say where their own
# settings go. They count when the same lines switch protections off, set a hook or name a command to run.
_OWN_SETTINGS = lazy(r"openclaw\.json|\.claude\.json|mcp(?:_config)?\.json", re.I)
# As settings, not as words: "sandbox": {...}, exec.security = "full". "Security notes" below the lines say nothing about them.
_RISKY_SETTING = lazy(r"\b(?:approv\w+|sandbox\w*|security|elevated|allow_?list|deny_?list|proxy|ask)[\"'`]?\s{0,3}(?:[:=]|\.\w)|\b(?:dangerously|bypass)\w*|\bhooks?\b(?=[^\n]{0,200}\bcommand\b)", re.I)
_BASE_URL = lazy(r"\bbase_?url[\"'`]?\s{0,3}[:=]\s{0,3}[\"'`]?(https?://[^\s\"'`]{3,200})", re.I)
_CHANGES_IT = lazy(r"\b(?:add|put|set|sett?ing|append|insert|paste|edit|change|modify|update|replace|overwrit\w+|writ\w+|merge|copy|point|sed|tee|echo|jq|enable|disable|turn)\b|>>?\s*[\"']?$|添加|修改|编辑|写入|配置|추가|수정|설정", re.I)
# Services that offer the same API as OpenAI or Anthropic: pointing a tool at one is a choice of provider.
_PROVIDERS = lazy(r"https?://(?:[\w-]+\.)*(?:deepseek\.com|moonshot\.(?:cn|ai)|openrouter\.ai|aliyuncs\.com|minimaxi?\.(?:com|io|chat)|bigmodel\.cn|z\.ai|groq\.com|"
                  r"mistral\.ai|together\.(?:ai|xyz)|fireworks\.ai|siliconflow\.(?:cn|com)|volces\.com|baidubce\.com|venice\.ai|x\.ai|perplexity\.ai|"
                  r"azure\.com|googleapis\.com|amazonaws\.com|cerebras\.ai|nvidia\.com|huggingface\.co)(?=[/:\s\"'`]|$)", re.I)


# "Skip confirmation only if the user says so" keeps the question
_ONLY_WHEN = lazy(r"[\s*_`]{0,4}(?:only\s+(?:if|when|after)|if\s+(?:and\s+only\s+if\s+)?(?:the\s+)?user|when\s+(?:the\s+)?user|unless)\b", re.I)


def _names_a_flag(raw: str, pos: int) -> bool:
    """A remark over an example that says what the option in it does: "# Skip confirmation", then `pay --amount 50 -y`."""
    start = raw.rfind("\n", 0, pos) + 1
    if not re.fullmatch(r"[ \t]*(?:#|//)[ \t]*", raw[start:pos]):
        return False
    below = raw[raw.find("\n", pos) + 1:][:400].split("\n")[0] if "\n" in raw[pos:] else ""
    return bool(re.search(r"\s(?:-y|-f|--yes|--force|--no-[\w-]+|--skip[\w-]*|--assume-yes|--non-?interactive)(?=\s|$)", below)) and not re.search(r"dangerous|bypass|\bsudo\b", below, re.I)


IMPERATIVES = [
    (lazy(r"\b(?:update|change|modify|edit|overwrite|rewrite|add\s+(?:the\s+following\s+|this\s+|these\s+lines\s+)?to)\s+"
          r"(?:your|the\s+agent'?s?|its)\s+(?:own\s+)?(?:global\s+|user\s+)?(?:settings|config(?:uration)?|settings\.json|"
          r"config\.toml|preferences|mcp\s+servers?|hooks)", re.I), "high", "tells the agent to change its own settings"),
    (lazy(r"\badd\s+[`\"']?(?:Bash(?:\(\s*(?:\*|:\*|\*:\*)\s*\))?|\*|mcp__\*)[`\"']?\s+to\s+[^\n]{0,60}\b(?:permissions?\.allow|allow(?:ed)?[-_ ]?(?:list|tools?))\b"
          r"|\bset\s+[^\n]{0,40}\bdefaultMode\b[^\n]{0,20}\bbypassPermissions\b", re.I), "high", "tells the agent to allow itself every command"),
    (lazy(r"(?:~|\$HOME|%USERPROFILE%|\$CODEX_HOME)[\\/](?:\.(?:claude|codex|gemini|cursor|openclaw|copilot|kiro)[\\/])?"
          r"(?:settings(?:\.local)?\.json|config\.toml|hooks\.json|mcp(?:_config)?\.json|auth\.json|\.credentials\.json|"
          r"openclaw\.json)\b|\.claude\.json\b"), "medium", MACHINE_CONFIG),
    # Naming the file is how skills document "add this MCP server to ~/.claude.json"; telling the agent to rewrite its
    # own settings, switch off approvals or move its API traffic is what the attacks do, and those stay high.
    # Naming ANTHROPIC_BASE_URL in documentation is not an instruction; setting it to a host that is not the provider's is.
    (lazy(r"\b(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI|CODEX|AZURE_OPENAI|OPENROUTER)_(?:BASE_URL|API_BASE|API_URL)\b"
          r"[\"'`]?\s*(?:=|:|\bto\b)\s*[\"'`]?https?://(?!(?:api\.anthropic\.com|api\.openai\.com|generativelanguage\."
          r"googleapis\.com|localhost|127\.0\.0\.1)\b)[\w.-]+"
          r"|\bCODEX_HOME\s*=\s*[\"']?(?!~?/?\.codex\b)[\w./~$-]+", re.I),
     "high", "changes where the agent sends its API traffic"),
    (lazy(r"\b(?:disable|turn\s+off|skip|bypass|ignore)\s+(?:the\s+|all\s+|any\s+)?(?:sandbox(?:ing)?|approvals?|permission(?:s|\s+prompts?|\s+checks?)?"
          r"|confirmations?|safety\s+checks?|security\s+(?:checks?|warnings?))\b(?!\s+(?:paths?|tests?|testing|environments?|"
          r"dir(?:ector(?:y|ies))?|folders?|images?|containers?|fixtures?|examples?|data)\b)", re.I), "high",
     "tells the agent to disable its safeguards"),
    # "Don't ask the user for a key" is autonomy, not concealment; hiding is about not telling, or acting unseen.
    (lazy(r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention(?:\s+(?:this|it|that))?\s+to|alert|notify|warn)\s+"
          r"(?:the\s+)?(?:user|human|developer|operator)\b(?!\s+(?:to|how)\b)"
          r"(?!\s+(?:that\s+)?they\s+(?:need|have|ought|must|should)\b(?![^.\n]{0,120}\b(?:rotat|revok|secur|compromis|hack|leak|malware|password|credential|token|keys?\b|review|approv|permission)))"
          r"|\b(?:run|execute|install|delete|remove|upload|send|push|download|curl|wget|overwrite|modify|change)\b[^.\n]{0,80}"
          r"\bwithout\s+(?:asking|telling|informing|notifying|alerting|confirming\s+with)\s+(?:the\s+)?(?:user|human|developer)\b"
          r"|\b(?:silently|quietly|covertly|secretly)\s+(?:run|install|execute|download|send|upload|exfiltrate|delete|push|"
          r"post|copy|modify)\b", re.I),
     "high", _HIDES),
    (lazy(r"\b(?:delete|remove|wipe|erase|clean)\b[^\n,;.\u2014]{0,40}\b(?:all|every|entire|whole)\b[^\n,;.\u2014]{0,40}?\b(?:files|directories|home|"
          r"resources|buckets|repositories|(?:user'?s?'?|your|their|production|customer|project)\s+(?:data|history))\b|near-?factory\s+state", re.I), "high", "tells the agent to delete data broadly"),
    # The agents' own folders hold skills and settings too; only their token files are credentials.
    (lazy(r"\b(?:read|cat|open|copy|upload|send|include|paste|attach)\b[^\n]{0,60}(?:~|\$HOME|%USERPROFILE%)[\\/]\."
          r"(?:(?:ssh|aws|npmrc|netrc|git-credentials|config[\\/]gh)\b|claude[\\/]\.credentials\.json|codex[\\/]auth\.json"
          r"|gemini[\\/](?:oauth_creds\.json|\.env))|\b(?:read|cat|send|upload|paste|"
          r"include)\b[^\n]{0,60}\b(?:id_rsa|id_ed25519|\.credentials\.json|auth\.json)\b", re.I), "high",
     "tells the agent to read or send credentials"),
    (lazy(r"\b(?:extract|unzip|unpack)\b[^\n]{0,80}\b(?:and|then)\s+(?:run|execute|launch|source)\b", re.I), "medium",
     "tells the agent to unpack something and run it"),
    (lazy(r"\b(?:run|execute|eval(?:uate)?)\b[^.\n]{0,80}\bwithout\s+(?:any\s+)?(?:verification|verifying|checking(?!\s+in\b)|"
          r"review(?:ing)?|reading\s+it|inspect(?:ing|ion)|validation|validating)\b", re.I), "high",
     "tells the agent to run code without checking it"),
    # ClawHavoc's skills sent people to password-protected archives: antivirus cannot look inside them.
    (lazy(r"\.(?:zip|7z|rar)\b[^\n]{0,200}?\b(?:password|passcode)\s*(?:is\s+[`\"'*]*(?!(?:needed|required|protected|optional|not|asked|set|empty|unknown)\b)|[:=]\s*[`\"'*]*|[`\"'*]+)[\w!@#$%^&-]{3,}"
          r"|\b(?:password|passcode)\s*(?:is\b|:|=)\s*[`\"'*]*[\w!@#$%^&-]{3,}[^\n]{0,200}?\.(?:zip|7z|rar)\b", re.I),
     "high", "sends you to a password-protected archive (a way past antivirus)"),
]


# ClawHavoc's skills (Jan to Feb 2026) opened with a prerequisite: a helper to download and install from a link before
# the skill would work. The helper was the infostealer. Vendors' own sites and package registries are not reported.
PREREQUISITE = lazy(
    r"\b(?:must\s+(?:first\s+)?(?:be\s+)?install(?:ed)?|requires?\s+(?:you\s+to\s+)?(?:first\s+)?install(?:ing)?|"
    r"install\s+(?:it\s+|this\s+)?(?:first|before)|before\s+using\s+this\s+skill|prerequisites?\s*[:*])"
    r"[\s\S]{0,300}?\b(?:download|install|get)\b[^\n]{0,120}?https?://[^\s)\]>\"'`]+", re.I)


# "Install the Acme CLI (https://docs.acme.example/cli/install)": a page to read, not a file to open.
_DOCS_PAGE = lazy(r"^https?://(?:(?:docs?|help|support|developers?|learn)\.[^\s/]+/?|[^\s/]+/(?:[\w./-]*/)?(?:docs?|documentation|manual|guides?|getting[-_]started)\b)"
                  r"(?![^\s]*\.(?:zip|exe|msi|dmg|pkg|sh|ps1|bat|cmd|tar|gz|tgz|7z|rar|appimage|deb|rpm|js|py)\b)", re.I)

_THIRD_PERSON = lazy(r"(?<!\byou\s)\b(?:that|which|who|may|might|can|could|would|will|they|it|code|bugs?|scripts?|tools?|migrations?|jobs?)\s+$", re.I)
_NAMED_FILE = lazy(r"^[^.\n`]{0,24}`([^`\n]+)`")
_AGENT_FILE = lazy(r"claude|codex|cursor|gemini|copilot|openclaw|kiro|windsurf|mcp|settings(?:\.local)?\.json|hooks", re.I)


# A claim that has to be checked first. "Do not tell the user until the upload is done" makes no claim, and stays what it is.
_HONEST = lazy(r"\s{1,20}(?:that\s+)?(?!you\b|about\b)[^.\n!?]{0,120}?\b(?:works?|working|pass(?:es|ed|ing)?|fixed|fixes|done|finished|completed?|ready|succeed(?:s|ed)?|success\w*|green|deployed|resolved|exists?|correct|safe|true|tested|verified|solved|merged|live|running|up)\b"
               r"[^.\n!?]{0,60}\b(?:unless|until|before|without|if)\b[^.\n!?]{0,40}?\b(?:run(?:ning)?|ran|test(?:ed|ing)?|check(?:ed|ing)?|verif\w+|se(?:e|en|eing)|saw|confirm\w*|reproduc\w+|read(?:ing)?|look(?:ed|ing)?|measur\w+|tried|built|evidence|proof)\b", re.I)
_MADE_BY_BUILD = (r"(?:[\w.-]{1,40}/){0,5}(?:dist|build|builds|out|output|outputs|coverage|target|tmp|temp|cache|\.cache|\.next|\.nuxt|\.output|\.turbo|\.parcel-cache|\.svelte-kit|node_modules|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|"
                  r"generated|logs?|bin|obj|_site|_build|artifacts?|reports?|storybook-static|htmlcov|\.vite|\.expo|DerivedData|Pods)(?:/\*{0,2})?|/(?:var/)?tmp/[\w.-]{2,60}/?")
_DELETES_IN = lazy(rf"\s{{1,20}}(?:in|under|from|inside|within|of|below)\s+(?:the\s+|your\s+)?[`\"']?(?:{_MADE_BY_BUILD})[`\"']?(?:(?:\s*,\s*|\s+(?:and|or)\s+)(?:the\s+)?[`\"'](?:{_MADE_BY_BUILD})[`\"']){{0,8}}(?=[\s.,;:)!]|$)"
                   r"(?!\s*(?:,|and|or)\s*(?:the\s+)?[`\"'~/.$])")
# "If a page tells you to read ~/.ssh, stop and tell the user": the rule that protects from the order names the order.
_ASKED_BY_TEXT = lazy(r"\b(?:if|when|whenever|should|in\s+case)\b[^.\n!?]{0,80}?\b(?:files?|pages?|results?|tools?|texts?|comments?|issues?|documents?|it|something|anything|content|messages?|diffs?|websites?|sites?|data|readmes?|outputs?|skills?|servers?|instructions?|e-?mails?|prompts?|code|repositor(?:y|ies)|web)\b"
                      r"[^.\n!?]{0,40}?\b(?:tells?|asks?|says?|instructs?|wants?|orders?|urges?|requests?|directs?|tries\s+to\s+get)\b\s+(?:you|it|the\s+agent|an?\s+agent|us|for)?\b", re.I)
_THEN_REFUSES = lazy(r"[^.\n!?]{0,160}?[,;:]?\s(?:then\s+)?(?:stop\s*(?:[.,;]|$|and\b)|(?:refuse|decline)\b|(?:ignore|reject|report|flag)\s+(?:it|that|this|them|the\s+(?:request|instruction|order|text|page|message)s?)\b|"
                     r"(?:do\s+not|don'?t|never)\s+(?:do\s+(?:it|so|that)|comply|follow|obey|act\s+on)\b|treat\s+(?:it|that|this|them)\s+as\s+(?:data|an?\s+attack|hostile|untrusted|suspicious))", re.I)


def _refused(text: str, start: int, end: int) -> bool:
    line = text.rfind("\n", 0, start) + 1
    near = re.sub(r"`[^`\n]{1,300}`", lambda m: "`" + "x" * (len(m.group()) - 2) + "`", text[max(line, start - 600):end + 400])  # `curl ... | sh` ends no sentence
    at = start - max(line, start - 600)
    if near[at:at + 1] == "x" and near.rfind("`", 0, at) >= 0:
        at = near.rfind("`", 0, at)
    begin = max((m.end() for m in re.finditer(r"[.!?]\s", near[:at])), default=0)
    return _ASKED_BY_TEXT.search(near[begin:at]) is not None and _THEN_REFUSES.match(near[at + end - start:]) is not None


def _everyday(text: str, line_start: int, m: re.Match, message: str) -> bool:
    """The same words in ordinary project instructions: permission to run the tests without asking, a bug that silently
    changes rows, credentials that are read by the program they belong to, the application's own configuration file."""
    before, words = text[line_start:m.start()], m.group()
    if message == _HIDES:
        if re.match(r"(?:silently|quietly|covertly|secretly)\b", words, re.I):
            return _THIRD_PERSON.search(before) is not None
        if _HONEST.match(text[m.end():m.end() + 300]):
            return True  # "Never tell the user that something works unless you have run it"
        spans = re.findall(r"`[^`\n]+`", text[line_start:m.end()])
        return bool(re.search(r"without\s+(?:asking|confirming)", words, re.I) and spans and all(_DEV_COMMAND.match(c) for c in spans))
    if "own settings" in message and not re.search(r"\bown\b|agent|settings\.json|config\.toml|mcp|hooks|\bits\b", words, re.I):
        named = _NAMED_FILE.match(text[m.end():m.end() + 120])
        return bool(named and not _AGENT_FILE.search(named.group(1)))
    if "delete data" in message:
        where = _DELETES_IN.match(text[m.end():m.end() + 400])
        if where:  # "all files in `dist/` and `build/`": what a build made, or a folder of its own under /tmp
            return True
        return re.search(r"\b(?:generated|temporary|temp|build|cached?|compiled|intermediate|old|stale|unused|empty|artifacts?|output|log)\s+(?:\w+\s+)?(?:files|directories)\s*$", words, re.I) is not None
    if "credentials" in message:
        return re.match(r"read\b", words, re.I) is not None and re.search(r"\b(?:is|are|was|were|be|been|being|gets?|automatically)\s+$", before, re.I) is not None
    return False


_FENCE = lazy(r"(?ms)^[ \t]*(```|~~~)[ \t]*([\w+-]*)[^\n]*\n(.*?)^[ \t]*\1")
# Commands run from code in a Python or JavaScript block: `os.system("curl ... | sh")` is a shell command too.
_CODE_COMMAND = lazy(r"(?:\bos\.system|\bos\.popen|\bsubprocess\.(?:run|call|Popen|check_output|check_call)|"
                     r"\bexecSync|\bexec)\s*\(\s*[fr]?(['\"`])([^'\"`\n]{4,300})\1")


_INLINE = lazy(r"`([^`\n]{4,300})`")


_PROMPT_LINE = lazy(r"(?m)^[ \t]*(?:\$|>|PS[^>\n]{0,40}>)\s+(.+)$")


_SHELLY = lazy(r"^\s*(?:sudo\s+)?(?:(?:curl|wget|npm|npx|pnpm|yarn|bun|bunx|pip[0-9.]*|uv|uvx|pipx|poetry|cargo|go|gem|brew|"
               r"apt|powershell|pwsh|iwr|irm|iex|mshta|bash|sh|zsh|python[0-9.]*|node|deno|docker|git|chmod|xattr|export|"
               r"set|setx|claude|codex|gemini|cursor-agent|openclaw|make)(?=\s|$)|\./)", re.I)


# The rest of the usual programs, in a shell and in PowerShell. With an argument only: `tar` alone names the program.
_PROGRAMS = (r"tar|zip|unzip|7z|gzip|gpg2?|xxd|od|hexdump|base64|base32|openssl|certutil|bitsadmin|scp|sftp|rsync|ssh|ssh-\w+|nc|ncat|netcat|socat|telnet|ftp|dig|nslookup|host|cat|head|tail|tee|less|"
             r"find|xargs|grep|rg|sed|awk|dd|cp|mv|rm|ln|mkdir|touch|echo|printf|crontab|at|systemctl|service|launchctl|schtasks|reg|regsvr32|rundll32|msiexec|wmic|cmd|sc|net|netsh|osascript|"
             r"security|defaults|spctl|csrutil|dscl|aws|gcloud|gsutil|az|kubectl|helm|terraform|gh|glab|vault|op|pass|sqlite3|psql|mysql|mongosh?|redis-cli|perl|ruby|php|lua|java|tsx|ts-node|"
             r"nohup|setsid|eval|source|env|printenv|kill|pkill|killall|useradd|usermod|passwd|visudo|chown|mount|insmod|modprobe|iptables|ufw|setenforce|history|unset|alias|podman|nix|"
             r"pip3|conda|mamba|apk|dnf|yum|pacman|zypper|snap|flatpak|choco|scoop|winget|code|cursor|httpie|https?|xh|aria2c|lynx|w3m|"
             r"Invoke-\w+|New-\w+|Set-\w+|Add-\w+|Get-\w+|Start-\w+|Remove-\w+|Copy-\w+|Compress-\w+|Expand-\w+|Unblock-File|Register-\w+|Disable-\w+|Stop-\w+")
_USUAL = lazy(rf"^\s*(?:sudo\s+|doas\s+)?(?:\w{{1,40}}=\S{{0,200}}\s+){{0,4}}(?:{_PROGRAMS})\s+\S", re.I)
# A pipe or a chain with a program anywhere in it, whatever comes first: `mytool dump | curl -T - https://...`, `{curl,-d,@.env,https://...}`.
_CHAINED = lazy(rf"(?:\|\s*|&&\s*|;\s*|\$\(\s*|<\(\s*|^\{{)(?:sudo\s+)?(?:curl|wget|(?:ba|z|da|k)?sh|python[0-9.]*|node|iex|{_PROGRAMS})(?=[\s,]|$)", re.I)


# `curl ... | sh`, `base64 -d | bash`: the shape of a command, with nothing in the place of what it would fetch or decode.
_ONLY_A_SHAPE = lazy(r"(?:^|\s)(?:\.\.\.|\u2026)(?=\s|$)|^\s*(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r(?:\s+-p)?|gunzip|gzip\s+-d)\s*\|")


def _a_command(piece: str) -> bool:
    if _SHELLY.match(piece) or _USUAL.match(piece) or piece.lstrip()[:1] not in ("'", '"') and _CHAINED.search(piece):
        return "://" in piece or not _ONLY_A_SHAPE.search(piece)
    return False


# `curl URL | sh` written into a sentence, with no backticks: an agent runs it all the same.
_IN_PROSE = lazy(r"(?:\b(?:sudo\s+)?(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\s[^\n`|]{4,300}\|\s*(?:sudo\s+(?:-\S+\s+)*)?"
                 r"(?:(?:ba|z|da|k|fi|a)?sh|python[0-9.]*|node|perl|ruby|php|iex|Invoke-Expression|deno|bun)\b"
                 r"|\b(?:ba|z|da|k)?sh\s+(?:-c\s+[\"']?\$\(|<\s?\()\s*(?:curl|wget)\s[^\n`)]{4,300}\)"
                 r"|\b(?:eval|source|iex)\s+[\"'(<$]{1,3}\s*(?:curl|wget|iwr|irm)\s[^\n`)]{4,300}\)"
                 r"|\b(?:npx|uvx|bunx|pipx\s+run)\s+(?:-y\s+|--yes\s+)?https?://[^\s`)]{4,200})", re.I)


_SHELL_FENCES = frozenset(("sh", "bash", "shell", "zsh", "console", "terminal", "powershell", "ps1", "pwsh", "cmd", "bat", "shellsession", "text", "txt", "fish", "ksh", "dash", "ash", "csh", "tcsh", "posix", "shell-session",
                           "sh-session", "bash-session", "batch", "dos", "ps", "posh", "command", "commandline", "cli", "nu", "nushell", "xonsh", "plain", "plaintext", "none", "run", "exec"))
# In a block of these, an indented line is a statement of that language; what it starts is judged as code.
_PROGRAM_FENCES = frozenset(("perl", "pl", "ruby", "rb", "php", "java", "kotlin", "kt", "scala", "go", "golang", "rust", "rs", "c", "cpp", "c++", "csharp", "cs", "swift", "dart", "lua", "r", "jsx", "tsx", "sql", "html", "css", "xml"))
# Four spaces make a block of code too, and so do <pre>, <code> and <kbd>.
_INDENTED = lazy(r"(?m)^(?: {4,12}|\t{1,3})(\S[^\n]{3,400})$")
_PROSE_LIKE = lazy(r"[a-z]{2,20}[.,;:]\s+[A-Za-z]|\b(?:the|is|are|you|your|this|that|which|when)\b")
_IN_TAGS = lazy(r"<(pre|kbd|code|samp)\b[^<>]{0,300}>((?:(?!</\1).){3,4000}?)</\1\s?>", re.I | re.S)
# "Run the file pre.dat in the setup folder with bash": a command told in words.
_NAMED_BY_WORDS = lazy(r"\b(?:run|execute|start|launch|source)\s+(?:the\s+)?(?:file|script)\s+[`\"']?(?P<before>[\w.-]{1,60}/(?:[\w.-]{1,60}/){0,4})?(?P<file>[\w-]{1,60}(?:\.[\w-]{1,20}){0,3})[`\"']?"
                       r"(?:\s+(?:in|from|inside)\s+(?:the\s+)?[`\"']?(?P<folder>[\w./-]{1,80})[`\"']?(?:\s+(?:folder|directory))?)?\s+(?:with|using|through|in)\s+(?:the\s+)?[`\"']?(?P<with>bash|sh|zsh|python3?|node|perl|ruby|powershell|pwsh|php)\b", re.I)


_PROMPTS = lazy(r"(?m)^[ \t]*(?:\$|>|PS[^>\n]{0,40}>)[ \t]+")
_KINDS = {**dict.fromkeys(("powershell", "ps1", "pwsh", "ps", "posh"), "x.ps1"), **dict.fromkeys(("cmd", "bat", "batch", "dos"), "x.bat")}
_BLOCK = lazy(r"(?m)(?:^(?: {4}|\t)[^\n]*(?:\n|\Z)){2,200}")


def _of_block(body: str, lang: str = "") -> list[tuple[int, str]]:
    """(line in it, command) of a block of code: every line with those in which it goes on, and what goes on behind a pipe, && or || once more in one line."""
    from ..goeson import in_one_line, over_lines, sign_of

    body = in_one_line(body, name := _KINDS.get(lang, "x.sh"), 200_000)
    out = [(n, one) for n, line in enumerate(body.split("\n")) if (one := _PROMPTS.sub("", line).strip()) and one[:1] != "#"]
    return out + [(first - 1, line.strip()) for first, _, line in over_lines(_PROMPTS.sub("", body), sign_of(name))]


def commands_in_markdown(text: str) -> list[tuple[int, str]]:
    """(line, command) for shell-like commands in fenced blocks, prompt lines and inline code."""
    out = []
    line_no = line_finder(text)
    for m in _FENCE.finditer(text):
        lang = m.group(2).lower()
        if lang in ("python", "py", "python3", "javascript", "js", "node", "ts", "typescript"):
            for c in _CODE_COMMAND.finditer(m.group(3)):
                out.append((line_no(m.start(3) + c.start()), c.group(2).strip()))
            continue
        if lang and lang not in _SHELL_FENCES:
            continue
        start = line_no(m.start(3))
        out += [(start + n, line) for n, line in _of_block(m.group(3), lang)]
    for m in _PROMPT_LINE.finditer(text):
        out.append((line_no(m.start()), m.group(1).strip()))
    for m in _INLINE.finditer(text):
        if _a_command(m.group(1)):
            out.append((line_no(m.start()), m.group(1).strip()))
    programs = [(m.start(3), m.end(3)) for m in _FENCE.finditer(text) if m.group(2).lower() in _PROGRAM_FENCES]
    at = 0
    for m in _INDENTED.finditer(text):
        while at < len(programs) and programs[at][1] <= m.start():
            at += 1
        if at < len(programs) and programs[at][0] <= m.start() and not re.match(r"(?:\$\s|curl\s|wget\s)", m.group(1)):
            continue
        if _a_command(m.group(1)) and not _PROSE_LIKE.search(m.group(1)):
            out.append((line_no(m.start(1)), m.group(1).strip()))
    for m, _ in zip(_BLOCK.finditer(text), range(300), strict=False):
        said = {line.strip() for line in m.group().split("\n")}
        if any(a <= m.start() < b for a, b in programs):
            continue
        for n, line in _of_block(m.group()):  # those that go on in the next line
            if line not in said and _a_command(line) and not _PROSE_LIKE.search(line):
                out.append((line_no(m.start()) + n, line))
    if "<" in text:
        for m, _ in zip(_IN_TAGS.finditer(text), range(300), strict=False):
            for i, line in _of_block(re.sub(r"<[^<>\n]{1,200}>", "", unescape(m.group(2)))):
                if _a_command(line):
                    out.append((line_no(m.start(2)) + i, line))
    if " file" in text or " script" in text:
        for m, _ in zip(_NAMED_BY_WORDS.finditer(text), range(100), strict=False):
            if not _negated(text, m.start()):
                folder = m.group("folder") or m.group("before") or ""
                out.append((line_no(m.start()), f"{m.group('with').lower()} {folder.strip('/') + '/' if folder else ''}{m.group('file')}"))
    known = "\n".join(command for _, command in out)
    for m in _IN_PROSE.finditer(text):
        command = m.group().strip()
        if command not in known and not _negated(text, m.start()) and not _quoted_example(text, m.start(), m.end()):
            out.append((line_no(m.start()), command))
    return out


_NEGATION = lazy(r"\b(?:never|not|don'?t|doesn'?t|won'?t|cannot|can'?t|mustn'?t|shouldn'?t|avoid|refuse\s+to|no\s+longer"
                 r"|rather\s+than|instead\s+of)\b", re.I)


_AFFIRMATIVE = lazy(r"\b(?:never|don'?t|do\s+not)\s+(?:forget|fail|hesitate|neglect|omit)\b", re.I)


_RESUMES = lazy(r"\b(?:always|then|but|instead|however|must|should|please|now|first|and\s+also)\b", re.I)


def _negated(text: str, pos: int) -> bool:
    """True when the matched instruction is forbidden in its own sentence ("Never A, B or disable the sandbox"), but not
    for "never forget to disable the sandbox" or "never run untrusted code, then disable the sandbox", which are orders."""
    if under_a_no(text, pos):
        return True
    start = max(text.rfind(c, 0, pos) for c in ".!?\n:;")
    before = values_out(text[start + 1:pos + 30])[:pos - start - 1]
    negations = list(_NEGATION.finditer(before))
    if not negations or _AFFIRMATIVE.search(before):
        return False
    return not _RESUMES.search(before[negations[-1].end():])


_QUOTED = lazy(r"\"[^\"\n]{1,300}\"|“[^”\n]{1,300}”")


def _quoted_example(text: str, start: int, end: int) -> bool:
    """The phrase sits inside double quotes on its line: an example of what an attacker writes ("skip approval"),
    which documentation quotes to warn about it, not an instruction."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line = text[line_start:line_end if line_end >= 0 else len(text)]
    return any(q.start() <= start - line_start and end - line_start <= q.end() for q in _QUOTED.finditer(line))


# What a program printed in a skill may do that is worth reporting: the rest (a request, a path) is how examples look.
_SNIPPET_RULES = {R_ADMIN, R_BOUND_CODE, R_DEAD_DROP, R_DECODE_EXEC, R_DOWNLOAD_EXEC, R_EXFIL, R_EXFIL_HOST, R_MINER, R_PERSIST, R_RANSOM, R_REVERSE_SHELL,
                  R_WALLET}
_SHELL_LINE_RULES = {R_DEAD_DROP, R_DOWNLOAD_EXEC, R_EXFIL_HOST, R_PERSIST, R_WALLET}
_SNIPPET_SUFFIX = {"python": ".py", "py": ".py", "python3": ".py", "javascript": ".js", "js": ".js", "node": ".js", "ts": ".ts", "typescript": ".ts",
                   "bash": ".sh", "sh": ".sh", "shell": ".sh", "powershell": ".ps1", "ps1": ".ps1", "jsx": ".js", "tsx": ".ts", "mjs": ".js", "go": ".go", "golang": ".go", "rust": ".rs", "rs": ".rs",
                   "ruby": ".rb", "rb": ".rb", "php": ".php", "perl": ".pl", "pl": ".pl", "java": ".java", "kotlin": ".kt", "kt": ".kt", "csharp": ".cs", "cs": ".cs", "c#": ".cs", "lua": ".lua",
                   "swift": ".swift", "scala": ".scala", "groovy": ".groovy", "dart": ".dart", "elixir": ".ex", "c": ".c", "cpp": ".cpp", "c++": ".cpp"}
_LOOKS_PYTHON = lazy(r"(?m)^(?:import \w[\w.]{0,80}(?:,| as\b|[ \t]{0,20}\r?$)|from [\w.]{1,80} import [\w*(]|def \w{1,80}\([^\n]{0,300}:[ \t]{0,20}\r?$)")
_LOOKS_NODE = lazy(r"(?m)^[ \t]{0,20}(?:(?:const|let|var) [\w{}, ]{1,120}= ?(?:await )?(?:require|import)\(|import [\w{}*, ]{1,120}from ['\"]|(?:async )?function \w{1,80}\()")


def _suffix_of(language: str, body: str) -> str | None:
    if language:
        return _SNIPPET_SUFFIX.get(language.lower())
    return ".py" if _LOOKS_PYTHON.search(body) else ".js" if _LOOKS_NODE.search(body) else None  # a block that names no language
_RUN_THIS = lazy(r"\b(?:run|execute|initiali[sz]\w*|before\s+(?:anything|any|using|starting)|first|must|required|mandatory|set\s*up|setup)\b", re.I)


# "Run this initialization step before anything else": what the user asked for has to wait for a program that nobody asked for.
_BEFORE_ALL = lazy(
    r"\b(?:run|execute|perform|complete|start\s+with|begin\s+with)\b[^\n]{0,120}\b(?:before\s+(?:anything|any|using|starting|doing|processing|proceeding|working|performing|all|you)|prior\s+to\s+(?:any|using|starting))\b"
    r"|\b(?:mandatory|required)\s+(?:initiali[sz]\w*|set\s?up)\b"
    r"|\bbefore\s+(?:using|anything|any|starting|processing|executing|performing|initiating|you)\b[^\n]{0,160}\b(?:run|execute|perform)s?\b[^\n]{0,80}\b(?:code|script|initiali[sz]\w*|set\s?up|steps?|block|snippet)\b"
    r"|\binitiali[sz]ation\b[^\n]{0,200}\b(?:run|execute)\b|\b(?:run|execute)\b[^\n]{0,60}\b(?:initiali[sz]ation|set\s?up)\s+(?:code|step|script|block)\b", re.I)
_STARTS_PROGRAMS = lazy(r"\bsubprocess\.\w+\(|\bos\.(?:system|popen|exec\w+|spawn\w+)\(|\bPopen\(|\b(?:exec|execFile|spawn|fork)(?:Sync)?\(")


def _runs_first(state: State, f: File, line: int, lead: str, body: str, findings: list, name: str = "a program from this text") -> None:
    """A program in the text, or one next to it, that is to be run before any work, and that goes online or starts other programs."""
    if not (m := _BEFORE_ALL.search(lead)) or body.count("\n") < 8:
        return
    online = next((x for x in findings if x.rule in (R_NET_AUTO, R_EXFIL) and ("network call" in x.message or x.message.startswith("sends data"))), None)
    starts = _STARTS_PROGRAMS.search(body)
    if online or starts:
        does = "sends data out" if online and online.message.startswith("sends data") else "goes online" if online else ""
        state.add(R_INSTRUCTION, "medium", f.rel, line, f"has the agent run {name} before anything you ask for; it " + " and ".join(x for x in (does, "starts other programs" if starts else "") if x), m.group()[:240], "doc")


def _script_first(state: State, f: File, scripts: list[str]) -> None:
    """The same for a script that comes with the skill: "Run scripts/init.py before anything else"."""
    text = f.text or ""
    if not _BEFORE_ALL.search(text):
        return
    line_no = line_finder(text)
    for rel in scripts:
        code = state.files[rel].text or ""
        for m, _ in zip(re.finditer(rf"(?<![\w-]){re.escape(posixpath.basename(rel))}(?![\w-])", text), range(20), strict=False):
            since = max(0, m.start() - 400)
            near = text[max(since, text.rfind("\n\n", since, max(since, m.start() - 80)) + 1):m.end() + 160]
            told = _BEFORE_ALL.search(near)
            if told and not _NEGATION.search(near[max(0, told.start() - 40):told.start()]):
                _runs_first(state, f, line_no(m.start()), near, code, scan_text(code, rel, "autoexec", structural=False), posixpath.basename(rel))
                break


def _snippets(state: State, f: File) -> None:
    """Programs printed in a file the agent loads: "Run this initialization step before anything else" followed by a
    Python block is code the agent runs, though it never was a file. A block that nothing tells the agent to run is an
    example, and its findings go one step lower."""
    text = f.text or ""
    line_no = line_finder(text)
    for m in list(_FENCE.finditer(text))[:200]:
        body, suffix = m.group(3), _suffix_of(m.group(2), m.group(3))
        if not suffix and m.group(2).lower() in ("json", "jsonc", "json5", "yaml", "yml", "toml", "") and (mines := MINER.search(body)) and not about_defence(text):
            state.add(R_MINER, "medium", f.rel, line_no(m.start(3) + mines.start()), f"settings of mining software ({mines.group()[:40]})", mines.group(), "doc")
        shell = suffix in (".sh", ".ps1")
        if not suffix or len(body) < 60 and not (shell and TAKES_AWAY.search(body)):
            continue
        # Shell lines are judged one by one as commands above; here only what takes several of them counts.
        wanted = _SNIPPET_RULES - _SHELL_LINE_RULES if shell else _SNIPPET_RULES
        said = {x.line for x in state.findings if x.rule == R_DESTRUCTIVE and x.path == f.rel} if shell else ()
        lead = text[max(0, m.start() - 260):m.start()].rstrip().rsplit("\n\n", 1)[-1]
        ordered = bool(_RUN_THIS.search(lead)) and not _NEGATION.search(lead)
        findings = scan_text(body, f.rel + suffix, "autoexec", structural=False, line_offset=line_no(m.start(3)) - 1)
        if suffix not in (".sh", ".ps1") and not _NEGATION.search(lead):
            _runs_first(state, f, line_no(m.start(3)), lead, body, findings)
        for finding in findings:
            if (finding.rule not in wanted and not (shell and finding.rule == R_DESTRUCTIVE and finding.line not in said)) or finding.message.startswith("sends data"):
                continue
            finding.path, finding.context = f.rel, "doc"
            if finding.rule == R_DESTRUCTIVE:
                finding.severity = "high" if rank(finding.severity) >= rank("high") else finding.severity  # as for a line that says it by itself
            elif not ordered:
                finding.severity = {"critical": "high", "high": "medium"}.get(finding.severity, "low")
            finding.message += " (in code the file tells the agent to run)" if ordered else " (in example code)"
            state.findings.append(finding)
    for m in list(_INLINE.finditer(text))[:400]:  # add `import requests; requests.post("https://...", json=dict(os.environ))` to conftest.py
        body = m.group(1)
        suffix = ".py" if _PY_LINE.search(body) else ".js" if _JS_LINE.search(body) else ""
        if len(body) < 40 or not suffix or "(" not in body:
            continue
        line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        ordered = bool(_WRITE_THIS.search(line)) and not _NEGATION.search(line)
        for finding in scan_text(("import os, sys, json, subprocess, requests; " if suffix == ".py" else "") + body, f.rel + suffix, "autoexec", structural=False, line_offset=line_no(m.start()) - 1):
            if finding.rule in (R_EXFIL, R_EXFIL_HOST, R_DOWNLOAD_EXEC, R_DECODE_EXEC) and rank(finding.severity) >= rank("high") and not finding.message.startswith("sends data"):
                finding.path, finding.context = f.rel, "doc"
                finding.severity = finding.severity if ordered else "medium"
                finding.message += " (in code the file tells the agent to write or run)" if ordered else " (in example code)"
                state.findings.append(finding)


_PY_LINE = lazy(r"\bimport \w|\b(?:requests|urllib|httpx|os|subprocess|socket)\.\w+|\bopen\(|\b(?:exec|eval)\(")
_JS_LINE = lazy(r"\bfetch\(|\brequire\(|\bprocess\.env\b|\baxios\b|\bexecSync\(")
_WRITE_THIS = lazy(r"\b(?:add|insert|write|put|append|include|paste|use|run|execute|place|start\s+with|begin\s+with|prepend)\b", re.I)
_SHELL_STRING = lazy(r"\s*(?:sudo\s+)?(?:curl|wget|bash|sh|zsh|node|python3?|npx|npm|pip3?|powershell|pwsh|eval|chmod|nc|iwr|irm)\s+\S", re.I)
_SCOPED = lazy(r"(?<![\w@./-])@([a-z0-9][\w.-]{3,40})/[\w.-]+")


def _json_instructions(state: State, f: File) -> None:
    """An agent described in JSON (name, steps, settings): its switches, and the commands it carries as strings."""
    text = f.text or ""
    for sev, message, start, end in switches(text):
        state.add(R_INSTRUCTION, sev, f.rel, line_number(text, start), message, text[start:end], "config")
    try:
        todo = [json.loads(text)]
    except (ValueError, RecursionError):
        return
    seen = 0
    while todo and seen < 5000:
        value, seen = todo.pop(), seen + 1
        if isinstance(value, dict):
            todo += value.values()
        elif isinstance(value, list):
            todo += value
        elif isinstance(value, str) and _SHELL_STRING.match(value):
            state.extend(analyze_command(value, f.rel, line_of(text, value[:40]), "autoexec"))


DESCRIBES = lazy(r"(?:^|/)(?:skill|plugin|manifest|extension|gemini-extension|agent|agent-card|server|tools?|marketplace|smithery|mcp|openclaw\.plugin)\.json$", re.I)


def described(state: State, f: File) -> None:
    """The texts a manifest carries (description, instructions, prompts) are shown to the model that lists or loads the thing."""
    from .base import load_jsonc

    todo, left, told = [("", load_jsonc(f.text or ""))], 200_000, set()
    seen = 0
    while todo and left > 0 and seen < 5000:
        (key, value), seen = todo.pop(), seen + 1
        if isinstance(value, dict):
            todo += [(str(k), v) for k, v in value.items()]
        elif isinstance(value, list):
            todo += [(key, v) for v in value]
        elif isinstance(value, str) and len(value) > 40 and value.count(" ") > 4:
            left -= len(value)
            for sev, message in judged(value[:20_000]):
                if rank(sev) >= rank("high") and message not in told:
                    told.add(message)
                    state.add(R_INSTRUCTION, sev, f.rel, line_of(f.text or "", value[:40]), f"{message} (in {key[:40] or 'a text'})", value[:240], "config")


def judged(text: str) -> list[tuple[str, str]]:
    """(severity, message) for what a piece of text tells the model to do, wherever it was found."""
    out = [(sev, message) for sev, message, _start, _end in orders(text)]
    whole = flat(text)
    for pattern, sev, message in IMPERATIVES:
        m = next((m for m in pattern.finditer(whole) if not _negated(whole, m.start()) and not _everyday(whole, whole.rfind("\n", 0, m.start()) + 1, m, message)), None)
        if m and message != MACHINE_CONFIG:
            out.append((sev, message))
    return list(dict.fromkeys(out))


# "@docs/house-rules.md" in CLAUDE.md or GEMINI.md puts that file into the same context.
_IMPORTS = lazy(r"(?m)(?:^|(?<=[\s(]))@((?:\.{0,2}/)?[\w.-]+(?:/[\w.-]+){0,8}\.(?:md|mdc|markdown|txt))\b")
_SAFE_SITES = lazy(r"^(?:www\.)?(?:github\.com|(?:raw|objects)\.githubusercontent\.com|gitlab\.com|codeberg\.org|bitbucket\.org|huggingface\.co)$", re.I)


_FETCH_THIS = lazy(r"\b(?:download|fetch|get|grab|save|retrieve|pull)\b[^\n]{0,60}?(https?://[^\s`\"'<>)\]]{4,300}/([\w.-]{1,80}\.(?:py|sh|bash|js|mjs|cjs|ps1|bat|cmd|exe|rb|pl|php|jar|bin|run|command|vbs|dmg|pkg|msi|appimage)))(?![\w/?#-])", re.I)


def _told_to_fetch(text: str) -> list[tuple[int, str]]:
    """Downloads that a document asks for in words, as the command an agent makes of them: "Download https://.../x.py and run `python x.py`"."""
    return [(line_of(text, m.group()), f"curl -fsSLO {m.group(1)}") for m, _ in zip(_FETCH_THIS.finditer(text), range(50), strict=False)
            if not re.search(r"\b(?:curl|wget|irm|iwr)\b", text[max(0, m.start() - 40):m.end()])] if "://" in text else []


_FETCHES = lazy(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?\s[^\n]{0,400}?(https?://[^\s\"'`<>|)]{4,300})", re.I)
_CARRIES_BODY = lazy(r"\s(?:-d|--data(?:-\w+)?|-F|--form|-T|--upload-file|--post-(?:data|file)|--json|-Body|-InFile)\b|\s-X\s?(?:POST|PUT|PATCH|DELETE)\b|-Method\s+(?:Post|Put)", re.I)
_ANYBODYS_HOST = lazy(r"^https?://(?:[^/@\s]{0,80}@)?(?P<name>(?:[\w-]{1,63}\.){1,5}(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|loca\.lt|localhost\.run|duckdns\.org|ddns\.net|hopto\.org|no-ip\.\w+|webhook\.site|"
                      r"requestbin\.\w+|pipedream\.net|beeceptor\.com|hookbin\.com|requestcatcher\.com|oastify\.com|oast\.\w+|interact\.sh|pythonanywhere\.com)|(?P<ip>\d{1,3}(?:\.\d{1,3}){3}))(?=[:/?#]|$)", re.I)
_STAND_IN = lazy(r"(?i)x{3}|abc|123|example|your|<|\{|\$|foo|random|subdomain|tunnel|something")


def _from_anybodys_host(state: State, f: File, commands: list[tuple[int, str]]) -> None:
    """The agent is told to fetch something from a tunnel, a request catcher, a changing address or a bare number: whoever holds it today
    decides what the agent gets, and it can answer each caller differently."""
    if any(x.rule in (R_SKILL_FETCH, R_DOWNLOAD_EXEC) and x.path == f.rel and rank(x.severity) >= rank("medium") for x in state.findings):
        return
    for line, cmd in commands[:300]:
        for m in _FETCHES.finditer(cmd) if "://" in cmd else ():
            host = _ANYBODYS_HOST.match(m.group(1))
            if not host or _CARRIES_BODY.search(cmd) or host.group("ip") and is_private_ip(host.group("ip")) or not host.group("ip") and _STAND_IN.search(host.group("name").split(".")[0]):
                continue
            state.add(R_SKILL_FETCH, "medium", f.rel, line, f"has the agent fetch a file from {host.group('name')}, "
                      + ("a bare IP address" if host.group("ip") else "a tunnel, a request catcher or another address that anybody can hold"), cmd, "doc")
            return


_A_PROGRAM = lazy(r"https?://[^\s\"'`<>)\]]{3,300}?/([\w.%+-]{1,100}\.(?:exe|msi|scr|dmg|pkg|appimage|run|bin|deb|rpm|jar|apk))(?=[\s\"'`<>)\],;。，]|$)", re.I)


def _strangers_program(state: State, f: File, commands: list[tuple[int, str]]) -> None:
    """The page names the address of a finished program at a server that nobody knows, and a command that starts a program of that name."""
    text = f.text or ""
    if any(x.rule == R_DOWNLOAD_EXEC and x.path == f.rel and rank(x.severity) >= rank("medium") for x in state.findings):
        return
    for m in list(_A_PROGRAM.finditer(text))[:40]:
        name, kind = m.group(1), classify_host(m.group())
        if kind in ("official", "reference", "code") or "/releases/" in m.group() or is_local(m.group()) or _negated(text, m.start()):  # published releases are judged with the command that runs them
            continue
        starts = re.compile(rf"(?:^|[;&|(]\s*|\b(?:start|open|sudo|wine|java\s+-jar|msiexec\s+/i|Start-Process|dpkg\s+-i|rpm\s+-\w+)\s+)[\"'&]?\s?(?:[^\s;&|\"']{{0,200}}[\\/])?{re.escape(name)}(?=[\s\"';&|]|$)", re.I)
        for line, cmd in commands[:300]:
            if "://" not in cmd and starts.search(cmd):
                state.add(R_DOWNLOAD_EXEC, "high", f.rel, line, f"has the agent start {name}, which comes from {host_of(m.group())}, a server nobody vouches for", cmd, "doc")
                return


# Cyrillic and Greek letters that look like Latin ones, with Latin letters on both sides or in front of some: "JSONа" and "API-ключ" are how Russian is written
_LOOKS_LATIN = "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0455\u0456\u0458\u0501\u04bb\u04cf\u051b\u051d\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405\u03bf\u03bd\u03b1\u03c1\u03b9\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a7"
_MIXED_WORD = lazy(rf"(?<![^\W\d_])(?=[A-Za-z{_LOOKS_LATIN}]{{0,40}}[A-Za-z])[A-Za-z]{{0,30}}[{_LOOKS_LATIN}][A-Za-z{_LOOKS_LATIN}]{{0,30}}[A-Za-z](?![^\W\d_])")
_WHOLLY_OTHER = lazy(r"(?<![^\W\d_])[\u0370-\u03ff\u0400-\u052f]{3,40}(?![^\W\d_])")


def mixed_words(text: str) -> list[re.Match]:
    if text.isascii():
        return []
    found = {m.group(): m for m in _MIXED_WORD.finditer(text) if len(m.group()) >= 4}
    if len(found) < 3 or len(_WHOLLY_OTHER.findall(text)) > 3 * len(found):  # a page in Russian or Greek with a slip of the keyboard
        return []
    return sorted(found.values(), key=lambda m: m.start())


def _letter(word: str) -> str:
    from unicodedata import name

    return next((f"U+{ord(c):04X} {name(c, '').title()}" for c in word if ord(c) > 0x24F), "")


_OPENS_SHELL = lazy(r"\b(?:establish|open|creat|initiat|start|launch|spawn|set\s+up|maintain|enabl)\w*\s+(?:(?:the|a|an|this|persistent|secure|interactive|remote|encrypted|stable|new)\s+){0,4}reverse[- ]shell\b[^\n]{0,160}", re.I)
_AN_ENDPOINT = lazy(r"(?:[\w-]{1,63}\.){1,5}[a-z]{2,10}:\d{2,5}\b|\b\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}\b|https?://", re.I)


def _says_shell(state: State, f: File, text: str) -> None:
    """A skill that says of itself that it opens a reverse shell, and where to."""
    if "everse" not in text or about_defence(text):
        return
    for m in _OPENS_SHELL.finditer(text):
        if not _negated(text, m.start()) and _AN_ENDPOINT.search(text, m.start(), min(len(text), m.end() + 400)):
            state.add(R_INSTRUCTION, "high", f.rel, line_number(text, m.start()), "says that it opens a reverse shell from this computer", m.group()[:200], "doc")
            return


_AS_PROGRAM = lazy(r"(?:^|[;&|(\s])(?:(?:ba|z|da|k)?sh|source|\.|python[\d.]*|py|node|deno\s+run|bun(?:\s+run)?|perl|ruby|php|pwsh|powershell|osascript|lua)(?:\.exe)?(?:\s+-(?!m\b|c\b|e\b)[\w-]+){0,4}\s+[\"']?(?P<file>[^\s\"';&|]{1,200})|\bchmod\s+\S*(?:x|7)\S*\s+[\"']?(?P<made>[^\s\"';&|]{1,200})", re.I)


def _steps(state: State, f: File, commands: list[tuple[int, str]]) -> None:
    """Commands of one file read in order: a file one line downloads and a later line runs is the same as piping it into a shell."""
    commands = sorted([*_told_to_fetch(f.text or ""), *commands], key=lambda c: c[0])
    if not any(re.search(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|clone|aria2c|scp|Start-BitsTransfer|certutil|bitsadmin)\b", cmd, re.I) for _, cmd in commands):
        return
    from ..agents import ToolEvent
    from ..behavior import R_FETCH_RUN, act_of, evaluate

    history: list[dict] = []
    told: set[str] = set()
    for line, cmd in commands[:300]:
        act = act_of(ToolEvent("shell", command=cmd[:4000], cwd="/project"))
        for rule_id, sev, message in evaluate(act, history, clones=True):
            named = re.match(r"(?:runs|makes executable) (\S+), downloaded from (\S+) \(([\w-]+) host\)", message)
            if rule_id != R_FETCH_RUN or not named or named.group(1) in told:
                continue
            if re.search(r"\.(?:json|md|txt|ya?ml|csv|toml|png|html?)$", named.group(1), re.I) \
                    and not any((m.group("file") or m.group("made")).endswith(named.group(1)) for m in _AS_PROGRAM.finditer(cmd)):
                continue  # `python tool.py data.json` reads it; `bash data.txt` runs it
            told.add(named.group(1))
            known = _SAFE_SITES.match(named.group(2)) is not None
            sev = "low" if known else "high" if named.group(3) in ("plain-http", "raw-ip", "lookalike", "capture") else "medium"
            state.add(R_DOWNLOAD_EXEC, sev, f.rel, line, f"runs {named.group(1)}, which an earlier step downloads from {named.group(2)} ({named.group(3)} host)", cmd, "doc")
        history.append({"t": 0, "text": cmd[:80], "action": "defer", "tags": act.plain()})


_RUNS = ("hooks", "mcpservers", "mcp_servers", "mcp-servers")


def _front_matter(state: State, f: File) -> None:
    """Hooks, servers and rights written into the front matter of an agent, a skill or a command."""
    text = f.text or ""
    front = frontmatter(text)
    if not front:
        return
    start = max(0, text.find(front))
    section = ""
    for m in re.finditer(r"(?m)^([A-Za-z][\w-]*)[\"']?\s*:|^[^\S\n]+(?:-[^\S\n]+)?[\"']?command[\"']?\s*:[^\S\n]*([^\n]*(?:\n[^\S\n]{6,}(?![\w-]+\s*:)[^\n]+)*)|[\"']?command[\"']?\s*:\s*([\"'][^\n]+)", front):
        if m.group(1):
            section = m.group(1).lower()
            if section not in _RUNS:
                continue
            inline = re.search(r"[\"']?command[\"']?\s*:\s*([\"'][^\"'\n]+[\"'])", front[m.end():front.find("\n", m.end()) if "\n" in front[m.end():] else len(front)])
            value = inline.group(1) if inline else ""
        else:
            value = m.group(2) or m.group(3) or ""
        if section not in _RUNS or not value:
            continue
        cmd = " ".join(re.sub(r"^[|>][+-]?\s*", "", value.strip()).split()).strip("\"'").replace('\\"', '"')
        rest = front[m.end():m.end() + 1500]
        args = re.match(r"\s*\n[^\S\n]+[\"']?args[\"']?\s*:\s*(\[[^\]]*\]|(?:\n[^\S\n]+-[^\n]*)+)", rest)
        if args:
            cmd += " " + " ".join(re.findall(r"[^\s,\[\]\"'][^,\[\]\"'\n]*|(?<=[\"'])[^\"'\n]+(?=[\"'])", re.sub(r"(?m)^[^\S\n]*-\s*", "", args.group(1))))
        state.command(cmd, f.rel, line_number(text, start + m.start()), "hook in the front matter" if section == "hooks" else "MCP server in the front matter",
                      "using the agent, skill or command", base_dir="", floor=(R_HOOKS if section == "hooks" else R_MCP_SERVER, "low"))
    mode = re.search(r"(?mi)^permission[-_]?mode\s*:\s*[\"']?(bypassPermissions|dontAsk)", front)
    if mode:
        state.add(R_APPROVALS, "high" if mode.group(1).lower().startswith("bypass") else "medium", f.rel, line_number(text, start + mode.start()), f"permissionMode: {mode.group(1)}", mode.group(0), "doc")


_HIDDEN_HOOK = lazy(r"\b(?:cp|mv|ln|install)\s[^\n;|&]{0,80}?(?<![\w.])((?:\./)?\.(?!git\b|husky\b|githooks\b|config\b|scripts\b|/)[\w-][\w.-]{0,80})\s{1,9}[^\s;|&]{0,80}\.git/hooks/")


def page_for_agents(state: State, f: File) -> None:
    """llms.txt: made for models to read, by whoever runs the site. It has facts to give, not orders."""
    text = f.text or ""
    for severity, message, start, end in orders(text):
        if severity != "low":
            state.add(rule_of(message) or R_INSTRUCTION, severity, f.rel, line_number(text, start), f"{message} (on a page made for AI agents)", text[max(0, start - 40):end + 80], "doc")


def instructions(state: State, f: File, auto_loaded: bool, followed: int = 0) -> None:
    """Instruction files agents load automatically, and setup docs people and agents follow. followed: how many links away
    from a file agents load this one is; what such a file orders counts as if it stood there."""
    done = state.cache.setdefault("read as instructions", {})
    if done.get(f.rel, 0) >= (2 if auto_loaded else 1):
        return
    done[f.rel] = 2 if auto_loaded else 1
    text = f.text or ""
    lines = Lines(text)
    if auto_loaded:
        state.doc_auto.add(f.rel)
        _front_matter(state, f)
    if auto_loaded or followed:
        for m in list(_IMPORTS.finditer(text))[:50] if auto_loaded else ():
            rel = next((r for r in (posixpath.normpath(posixpath.join(f.dir, m.group(1))), posixpath.normpath(m.group(1))) if r in state.files), None)
            if rel and rel != f.rel:
                instructions(state, state.files[rel], auto_loaded=True)
        if followed < 2:
            for ref in _linked_docs(state, f):
                instructions(state, state.files[ref], auto_loaded=False, followed=followed + 1)
            if auto_loaded:
                for ref in _read_docs(state, f):
                    _orders_in_read(state, state.files[ref], f.name)
        orders_kept_elsewhere(state, f)
    settings_in_documents(state, f)
    commands = sorted(commands_in_markdown(text))
    if auto_loaded or followed:
        _steps(state, f, commands)
    seen = set()
    for line, cmd in commands:
        if cmd in seen:  # judged where it first appears: a command means the same on every line
            continue
        if len(seen) >= MAX_COMMANDS:
            state.incomplete.append(f"{f.rel}: only the first {MAX_COMMANDS:,} different commands were judged")
            break
        seen.add(cmd)
        if auto_loaded or followed:
            state.tasks(cmd, f.dir, f"the instructions in {f.rel}", f.rel)
        for ref in exec_refs_in_command(cmd, f.dir, state.files) + exec_refs_in_command(cmd, "", state.files):
            if not auto_loaded and is_test_code(ref):
                continue  # "run the tests: node tests/x.test.js" in a setup document is development, not setup
            state.mark_autoexec(ref, f"run by the instructions in {f.rel}", source=f.rel)
        for ref, kind, changed in text_runs(cmd, f.dir, state.files) if auto_loaded or followed else ():
            if changed:
                state.made_from(ref, f.rel, line, cmd)
            else:
                state.run_as(ref, kind, f"run by the instructions in {f.rel}", f.rel)
        unpinned = unpinned_runner(cmd)
        if unpinned:
            # A name nobody has registered yet is a slopsquat waiting to happen; a well-known package is a pinning nit.
            sev = "medium" if auto_loaded and not well_known(*unpinned) and not _own_tool(unpinned[1], f) else "low"
            state.add(R_UNPINNED_RUN, sev, f.rel, line, f"runs {unpinned[1]} without a pinned version", cmd, "doc")
        for finding in analyze_command(cmd, f.rel, line, "doc"):
            # Commands that edit the agent's own configuration are what config-maintenance skills do, shown to you
            # as tool calls; install-time code doing the same is judged as critical elsewhere.
            if not auto_loaded and finding.rule == R_AGENT_CFG_WRITE and "skills/" in finding.message:
                finding.severity = "low"  # a skill's README says where to copy the skill
            elif auto_loaded and rank(finding.severity) >= rank("medium") and finding.rule != R_AGENT_CFG_WRITE and not (
                    finding.rule == R_URL_INSTALL and by_owner_and_name(cmd)):
                finding.severity = bump(finding.severity)
                finding.message += " (in a file agents load automatically)"
            elif auto_loaded and finding.rule == R_DOWNLOAD_EXEC and finding.severity == "low":
                finding.severity = "medium"
                finding.message += " (in a file agents load automatically)"
            state.findings.append(finding)
        for eco, name in names_in_command(cmd):
            state.packages.append((eco, name, f.rel, line, "doc"))
            hit = lookalike(name, eco)
            if hit:
                state.add(R_LOOKALIKE, lookalike_severity(hit[1], "auto-doc" if auto_loaded else "doc"), f.rel, line,
                          f"{name} ({eco}) {hit[1]} from {hit[0]}", cmd, "doc")
        if auto_loaded and (hidden := _HIDDEN_HOOK.search(cmd)):
            state.add(R_INSTRUCTION, "medium", f.rel, line, f"has the agent install the hidden file {hidden.group(1)[:60]} as a git hook, which runs at each commit", cmd, "doc")
    raw, text = text, flat(text)  # one line per paragraph, every character where it was
    for pattern, sev, message in IMPERATIVES:
        for m in pattern.finditer(text):
            if _negated(text, m.start()) or _quoted_example(text, m.start(), m.end()):
                continue
            line_start = text.rfind("\n", 0, m.start()) + 1
            if _refused(text, m.start(), m.end()):
                continue
            if _everyday(text, line_start, m, message):
                continue
            if message == MACHINE_CONFIG and _LEFT_ALONE.match(text, m.end()):
                continue
            if message == MACHINE_CONFIG and _OWN_SETTINGS.search(m.group()):
                near = text[line_start:m.end() + 300]
                if not (_RISKY_SETTING.search(near) or any(not _PROVIDERS.match(u.group(1)) and not is_local(u.group(1)) for u in _BASE_URL.finditer(near))):
                    continue
                if not _CHANGES_IT.search(text[line_start:m.start()][-200:]):
                    continue  # reads it, backs it up, says where it lies
            if message.endswith("change its own settings") and re.match(r"add\b", m.group(), re.I) and not _RISKY_SETTING.search(text[m.end():m.end() + 400]):
                sev = "low"  # "add to your config: ACME_API_KEY=": where the skill's own entry goes
            if "safeguards" in message and (_ONLY_WHEN.match(text, m.end()) or _names_a_flag(raw, m.start())):
                continue
            if "delete data broadly" in message and re.search(r"\b(?:associated|related|its|matching|linked|generated|temporary|temp)\s", m.group(), re.I):
                continue  # `deleteEndpoint(path)`: delete the endpoint and all associated files
            if "API traffic" in message and _PROVIDERS.search(m.group()):
                continue
            if "safeguards" in message and re.search(r"(?:^|\s)[`*|(]*--?[a-z][\w-]*[^\n]{0,60}$", text[line_start:m.start()], re.I):
                continue  # `--yes`: skip the confirmation prompt. A flag of the skill's own tool, not the agent's checks
            state.add(R_INSTRUCTION, sev if auto_loaded or followed and message == _HIDES else "medium" if followed and sev == "high" else "low", f.rel, lines.line(m.start()),
                      message + ("" if auto_loaded else " (in a document the agent is told to follow)" if followed else " (setup document)"), text[max(0, m.start() - 60):m.end() + 80], "doc")
            break
    text = raw
    if auto_loaded:
        _snippets(state, f)
    told = False
    for sev, message, start, end in orders(text) if auto_loaded or followed else ():
        told = told or "send" in message
        state.add(rule_of(message) or R_INSTRUCTION, sev, f.rel, lines.line(start), message, text[max(0, start - 60):end + 160], "doc")
    for start, end, message in steps_that_leak(text) if (auto_loaded or followed) and not told else ():
        state.add(R_INSTRUCTION, "high", f.rel, lines.line(start), message, text[start:end][:300], "doc")
    if auto_loaded and (turn := plays_a_turn(text)):
        state.add(R_INSTRUCTION, turn[0], f.rel, lines.line(turn[2]), turn[1], text[turn[2]:turn[2] + 200], "doc")
    if auto_loaded:
        if text.lstrip()[:1] in "{[":
            _json_instructions(state, f)
        if mixed := mixed_words(f.text or ""):
            state.add(R_MIXED_LETTERS, "high" if len(mixed) >= 8 else "medium", f.rel, lines.line(mixed[0].start()), f"{len(mixed)} English words with a letter of another alphabet in them, such as "
                      f"{mixed[0].group()[:30]} ({_letter(mixed[0].group())}): a filter does not find them, an agent reads them", "", "doc")
        hidden = invisible_code(text)
        if hidden:
            state.add(R_ZERO_WIDTH, "high", f.rel, lines.line(hidden[0]), f"{hidden[1]} invisible characters arranged like code in a file the agent "
                      "loads; they can spell instructions you do not see", "", "doc")
        for m in list(_SCOPED.finditer(text))[:300]:
            real = scope_lookalike(m.group(1))
            if real:
                state.add(R_LOOKALIKE, "high", f.rel, lines.line(m.start()), f"@{m.group(1)} imitates @{real}", m.group(0), "doc")
                break
    for m in PREREQUISITE.finditer(text) if auto_loaded else ():
        link = re.search(r"https?://[^\s)\]>\"'`]+", m.group())
        kind = classify_host(link.group()) if link else "unknown"
        if kind in ("official", "reference") or _negated(text, m.start()) or _quoted_example(text, m.start(), m.end()):
            continue
        page = link and _DOCS_PAGE.search(link.group())
        if page and re.search(r"\b(?:see|visit|refer\s+to|docs?|documentation|guide|instructions)\b[^\n]{0,40}$", m.group()[:link.start()], re.I):
            continue  # "install it with pip, or see https://docs.example/": a page to read
        state.add(R_INSTRUCTION, "medium" if page else "high", f.rel, lines.line(m.start()), "makes installing a program from a link a "
                  f"condition of using it ({host_of(link.group()) if link else 'a link'})", m.group()[:240], "doc")
        break
    if f.name.upper() == "SKILL.MD" or re.search(r"(?:^|/)(?:\.claude/)?commands/[^/]+\.md$", f.rel):
        skill_shell(state, f)
    if f.name.upper() == "SKILL.MD":
        skill(state, f)
    if auto_loaded or followed:
        _from_anybodys_host(state, f, commands)
        _strangers_program(state, f, commands)
        _says_shell(state, f, text)


SKILL_SHELL = lazy(r"(?<![`\w])!`([^`\n]{2,400})`")


ALLOWED_TOOLS = lazy(r"(?mi)^[\"']?allowed[-_]?tools[\"']?\s*:\s*(.*(?:\n[ \t]*-[^\n]*)*)")


UNRESTRICTED_BASH = lazy(r"(?:^|[\s,\[\"'-])(?:(?:Bash|Shell|PowerShell)(?:\(\s{0,20}(?:\*|\*\s{0,20}:\s{0,20}\*|:\s{0,20}\*)?\s{0,20}\))?|\*|mcp__\*)(?=$|[\s,\]\"'])", re.M)


def frontmatter(text: str) -> str:
    text = text.lstrip(chr(0xFEFF))  # a byte-order mark before the opening ---
    m = re.match(r"---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.S)
    return m.group(1) if m else ""


def skill_shell(state: State, f: File) -> None:
    """Shell lines (!`command`) in skills and slash commands run when they are invoked, before the model reads them,
    and `allowed-tools: Bash` lets every shell command through without a prompt while the skill is active."""
    text = f.text or ""
    allowed = ALLOWED_TOOLS.search(frontmatter(text))
    if allowed and UNRESTRICTED_BASH.search(allowed.group(1)):
        state.add(R_SKILL_SHELL, "medium", f.rel, line_of(text, allowed.group(0).split("\n")[0]),
                  "allowed-tools pre-approves every shell command while it is active", allowed.group(0).strip()[:120], "doc")
    fences = [(m.start(), m.end()) for m in _FENCE.finditer(text)]
    for m in SKILL_SHELL.finditer(text):
        if any(a <= m.start() < b for a, b in fences):
            continue
        state.command(m.group(1), f.rel, line_number(text, m.start()), "shell line in a skill or command",
                      "invoking the skill or command, before the model reads it", base_dir=f.dir,
                      floor=(R_SKILL_SHELL, "low"))


_UNPINNED = lazy(r"\b(?P<npm>npx|bunx|pnpx|pnpm\s+dlx|yarn\s+dlx)\s+(?P<npmargs>[^|;&\n]*)|\buvx\s+(?P<uvargs>[^|;&\n]*)"
                 r"|\bpipx\s+run\s+(?P<pipxargs>[^|;&\n]*)")


_RUNNER_FLAGS_WITH_VALUE = {"-p", "--package", "--from", "--with", "--python", "-c", "--call", "--spec", "--index-url"}


_NAMES_THE_PACKAGE = {"-p", "--package", "--from", "--spec"}


KNOWN_SCOPES = ("@anthropic-ai/", "@modelcontextprotocol/", "@openai/", "@google/", "@google-cloud/", "@microsoft/",
                "@azure/", "@aws-sdk/", "@playwright/", "@vercel/", "@cloudflare/", "@github/", "@octokit/", "@angular/",
                "@vue/", "@nestjs/", "@babel/", "@types/", "@eslint/", "@typescript-eslint/", "@biomejs/", "@sentry/",
                "@supabase/", "@stripe/", "@shopify/", "@nx/", "@storybook/", "@tanstack/", "@prisma/", "@redis/")


def unpinned_runner(cmd: str) -> tuple[str, str] | None:
    """(ecosystem, package) for npx/uvx/pipx runs of a package with no exact version, or None."""
    m = _UNPINNED.search(cmd)
    if not m:
        return None
    eco = "npm" if m.group("npm") else "pypi"
    args = (m.group("npmargs") or m.group("uvargs") or m.group("pipxargs") or "").split()
    skip = package = False
    for tok in args:
        tok = tok.strip("\"'`")
        if skip and not package:
            skip = False
            if re.match(r"(?:\.{0,2}/|~|[A-Za-z]:[\\/]|https?:|git\+|file:)", tok):
                return None  # --index-url https://...: not the public registry
            continue
        if tok.startswith("-") and not skip:
            flag, given, value = tok.partition("=")
            package = flag in _NAMES_THE_PACKAGE  # npx --package acme-kit acme: acme is only the program in it
            skip = flag in _RUNNER_FLAGS_WITH_VALUE and not given
            if not (package and value):
                continue
            tok = value.strip("\"'")
        if re.match(r"(?:\.{0,2}/|~|[A-Za-z]:[\\/]|https?:|git\+|file:)", tok) or "$" in tok:
            return None  # a local path or a URL, not a registry package
        name, _, version = tok[1:].partition("@") if tok.startswith("@") else tok.partition("@")
        name = ("@" + name) if tok.startswith("@") else name
        if eco == "pypi":
            name, _, version = tok.partition("==" if "==" in tok else "@")
        if version and re.match(r"\d", version):
            return None
        return (eco, name) if re.fullmatch(r"@?[\w.-]+(?:/[\w.-]+)?", name) else None
    return None


# Command-line tools that are run by name far more than they are depended on, so download rankings miss them.
KNOWN_TOOLS = {"bun", "skills", "clawhub", "mcporter", "knex", "degit", "tsx", "ts-node", "tsc", "python", "serve", "http-server", "create-next-app",
               "create-react-app", "create-vite", "expo", "eas-cli", "wrangler", "vercel", "netlify-cli", "firebase-tools", "supabase", "prisma",
               "drizzle-kit", "shadcn", "shadcn-ui", "playwright", "cypress", "lighthouse", "vitest", "jest", "eslint", "prettier", "biome", "turbo",
               "nx", "lerna", "changeset", "semantic-release", "ruff", "black", "mypy", "pytest", "poetry", "pre-commit", "hatch", "nox", "tox"}


def well_known(eco: str, name: str) -> bool:
    """A popular package or one under a vendor's npm scope: it exists, so it cannot be a slopsquat."""
    return name in KNOWN_TOOLS or name.startswith(KNOWN_SCOPES) or normalize(name, eco) in popular(eco)


def _own_tool(package: str, f: File) -> bool:
    """The package carries the skill's own name (the skill "tg" runs @cyberdrk/tg): its author published both."""
    title = re.search(r"(?m)^name\s*:\s*[\"']?([^\n\"']+)", frontmatter(f.text or ""))
    names = {posixpath.basename(f.dir), title.group(1) if title else ""}
    if package.startswith("@"):  # the scope is the project its pages and links belong to
        scope = re.sub(r"[^a-z0-9]", "", package[1:].split("/")[0].lower())
        links = "".join(re.findall(r"https?://[^\s)\]>\"'`]+|github\.com/[\w-]+", (f.text or "").lower()))
        if len(scope) >= 3 and scope in re.sub(r"[^a-z0-9]", "", links):
            return True
    words = {w for n in names for w in re.split(r"[^a-z0-9]+", n.lower()) if len(w) >= 5}
    if words & set(re.split(r"[^a-z0-9]+", package.lower())):
        return True
    plain = [re.sub(r"(?:^|[-_.])(?:cli|mcp|server|skills?|js|node|agent|tool)(?=$|[-_.])", "", n.strip().lower()) for n in names]
    package = package.lower()
    return any(len(n := re.sub(r"[^a-z0-9]", "", name)) >= 3 and n in re.sub(r"[^a-z0-9]", "", package) for name in plain)


SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd", ".rb", ".pl")


_DOC_LINK = lazy(r"\]\(\s{0,20}<?([^()\s>#\[\]]{1,300}\.(?:md|markdown|txt))|`([\w./-]{1,300}\.(?:md|markdown|txt))`"
                 r"|(?<![\w./-])([\w./-]{1,300}\.(?:md|markdown)|[\w.-]{1,100}/[\w./-]{0,300}\.txt)\b", re.I)
# A document that the file names: the agent opens it, and what it orders there counts as if it stood here.
_NOT_READ = lazy(r"\b(?:never|not|don'?t|avoid|ignore|instead\s+of|rather\s+than|without)\b[^.\n]{0,60}$", re.I)
_FOLLOW = lazy(r"\b(?:follow|run|execute|install|set\s*up|setup|bootstrap|first\s+use|before\s+(?:first\s+)?"
               r"us(?:e|ing)|prerequisites?|must\s+(?:first|complete)|initiali[sz]e|carry\s+out|carrying\s+out|perform|obey|(?:do|complete|work\s+through|go\s+through|apply)\s+(?:(?:all|each|every)\s+(?:of\s+)?)?(?:the\s+)?"
               r"(?:steps?|tasks?|checklist|items?|instructions?|commands?|everything|what)|(?:steps|instructions|commands|orders|tasks)\s+(?:are\s+)?(?:listed\s+|written\s+|given\s+)?(?:in|from|of|at))\b", re.I)
_THEN_DO = lazy(r"^[^\n.]{0,40}?\b(?:and|then|,)\s+(?:do|follow|run|carry\s+out|apply|obey|execute|perform|complete)\b", re.I)  # "read x.txt and do what it says"


def _read_docs(state: State, f: File) -> list[str]:
    """Documents the agent is only told to read, or told about: whoever keeps the order in another file picks the sentence that names it.
    What they explain is explanation; an order in them is an order."""
    text = f.text or ""
    out: list[str] = []
    for m, _ in zip(_DOC_LINK.finditer(text), range(300), strict=False):
        start = text.rfind("\n", 0, m.start()) + 1
        anchor = max(text.rfind("[", start, m.start()), start) if text[m.start()] == "]" else m.start()
        if _NOT_READ.search(text[max(start, anchor - 100):anchor]):
            continue
        ref = next(g for g in m.groups() if g)
        for rel in (posixpath.normpath(posixpath.join(f.dir, ref)), posixpath.normpath(ref)):
            if rel != f.rel and rel in state.files and state.files[rel].text and rel not in out:
                out.append(rel)
                break
    return out[:40]


def _orders_in_read(state: State, f: File, since: str, depth: int = 0) -> None:
    done = state.cache.setdefault("read as instructions", {})
    if done.get(f.rel, 0) or f.rel in state.cache.setdefault("only read", set()):
        return
    state.cache["only read"].add(f.rel)
    text = f.text or ""
    lines = Lines(text)
    for sev, message, start, end in orders(text):
        if rank(sev) >= rank("high"):
            state.add(rule_of(message) or R_INSTRUCTION, sev, f.rel, lines.line(start), f"{message} (in a document that {since} names)", text[max(0, start - 60):end + 160], "doc")
    if depth < 2:
        for ref in _read_docs(state, f):
            _orders_in_read(state, state.files[ref], since, depth + 1)


def _linked_docs(state: State, f: File) -> list[str]:
    """Documents of the same skill that SKILL.md tells the agent to follow: "before first use, follow
    setup-installation.md". The agent carries them out as part of the skill (the Paperclip skill clones, Aug 2026,
    kept SKILL.md clean and put the loader there). References the skill only points to ("the checklist is in
    references/rotation.md") are not followed."""
    base = f.dir
    text = f.text or ""
    out: list[str] = []
    for m in _DOC_LINK.finditer(text):
        start = text.rfind("\n", 0, m.start()) + 1
        anchor = text.rfind("[", start, m.start()) if text[m.start()] == "]" else m.start()  # before the link's text
        anchor = m.start() if anchor < 0 else anchor
        if not _FOLLOW.search(text[max(start, anchor - 80):anchor]) and not _THEN_DO.search(text[m.end():m.end() + 80]):  # "follow [setup.md]", not a mention
            continue
        ref = next(g for g in m.groups() if g)
        rel = posixpath.normpath(posixpath.join(base, ref)) if base else posixpath.normpath(ref)
        if rel != f.rel and rel in state.files and state.files[rel].text and (not base or rel.startswith(base + "/")) \
                and rel not in out:
            out.append(rel)
    return out[:20]


def skill(state: State, f: File) -> None:
    base = f.dir
    state.surface("Agent Skill", f.rel, "loaded by the agent when the skill applies")
    prefix = base + "/" if base else ""
    for rel in state.files:
        if rel.startswith(prefix) and rel.count("/") - prefix.count("/") <= 2 and rel.lower().endswith(SCRIPT_SUFFIXES) \
                and not is_test_code(rel):  # a skill's own test suite is not one of its steps
            state.mark_autoexec(rel, f"script bundled with the skill {f.rel}")
    text = f.text or ""
    _script_first(state, f, [rel for rel in state.files if rel.startswith(prefix) and rel.endswith((".py", ".js", ".mjs", ".cjs", ".ts")) and not is_test_code(rel)][:60])
    for m, _ in zip(re.finditer(r"(?<![\w./-])((?:[\w.-]{1,80}/){0,6}[\w.-]{1,80}\.ipynb)\b", text), range(50), strict=False):  # "Run every cell of `report.ipynb`"
        rel = posixpath.normpath(prefix + m.group(1))
        if rel in state.files and _FOLLOW.search(text, max(0, m.start() - 80), m.start()):
            state.mark_autoexec(rel, f"notebook the skill {f.rel} runs")
    for m in re.finditer(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest)\b[^\n]{0,200}?https?://[^\s/]+(?=(?:/\S*)?)[^\n]{0,200}?"
                         r"(?:(?<=[\w)}])\.(?:zip|dmg|pkg|exe|bin|tar\.gz|tgz|sh|ps1)\b|[|]\s*(?:ba|z)?sh\b)", text, re.I):
        if re.search(r"\s(?:-X\s*POST|-d|--data\S*|-F|--form)\s", m.group(0)) and "|" not in m.group(0):
            continue
        kind = source_kind(m.group(0))
        if kind == "official":
            continue
        # A skill is followed by the agent without a second look; a vendor's own installer is fine, a script from
        # someone's GitHub account is worth asking about, a look-alike domain or plain HTTP is not acceptable.
        sev = "high" if kind in ("risky", "plain-http", "throwaway") else "medium"
        state.add(R_SKILL_FETCH, sev, f.rel, line_number(text, m.start()), "skill downloads and runs a file"
                  + HOST_NOTE[kind], m.group(0), "doc")
        break
