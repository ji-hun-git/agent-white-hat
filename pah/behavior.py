"""Indicators of attack: judge a step by the steps the session took before it.

One step can look harmless while the sequence is an attack: read ~/.aws/credentials, then a few steps later send a
request to a host nobody has heard of; download a file, then make it executable, then run it. Endpoint products judge
behavior this way (CrowdStrike calls these indicators of attack, Palo Alto's Cortex XDR follows causality chains).
Here the steps are the tool calls an agent makes, as its hooks see them, recorded per session by session.py.

Each step is reduced to tags, and the rules below look for the orders attacks take:

  cred      a credential store read: a key file, a token command (gh auth token, ...); "weak" for .env files,
            secret environment variables and environment dumps
  hunt      a search for secrets across the home folder or the whole disk
  stage     credential folders packed into an archive or encoded
  send      data sent to a host: unknown, raw-ip, exfil (capture or tunnel service), publish (a gist, a repository, a
            package registry, cloud storage) or mcp (an MCP tool that posts, sends or creates)
  fetch     a file downloaded, with the host's kind and where it was saved
  arm       a file made executable or stripped of its downloaded-from-the-internet mark
  run       a file run by its path
  move      a file copied, renamed, decoded or unpacked: "from|to", so a download keeps its history under a new name
  persist   something set to run at login, on a schedule, or on every git or package command
  agentcfg  an agent's settings, hooks or instructions changed
  tamper    the guard or an agent's permission checks switched off
  wipe      shell history or logs cleared
  pkgrun    a package installed or run by name (npx, uvx, pip install <name>): what injected text asks for
  injected  a tool's output carried instructions aimed at the agent (outputs.py)
"""
from __future__ import annotations

import os
import posixpath
import re
import time
from collections import defaultdict

from .hashes import sha256
from .indicators import CLOUD_KEYS, EXFIL_HOSTS, KEPT_SECRETS, SECRET_PATHS, is_private_ip
from .lazyre import lazy
from .model import rank, rule
from .plaindata import dataclass, field
from .stepwords import PRINTS_ENV, acts, carries, filled_names, in_use, only_names, packed, picked_up, taken_in, wild_dotenv

R_CRED_SEND = rule(
    "PAH-B001", "Credentials read, then data sent out",
    "The session read a credential store (an SSH key, cloud credentials, a token command) and a later step sends data "
    "to a host that is not a known service. Each step alone can be ordinary; in this order they are how stealers and "
    "prompt-injected agents take keys (s1ngularity asked agents to find and upload secrets).",
    "Do not allow the send until you know what it carries and who receives it. If it already ran, rotate the "
    "credentials that were read.",
    attack=("T1552.001", "T1041"), owasp=("ASI02", "LLM02"),
    refs=("https://www.crowdstrike.com/en-us/cybersecurity-101/threat-intelligence/indicators-of-attack-ioa/",
          "https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/"))
R_FETCH_RUN = rule(
    "PAH-B002", "Downloaded file made executable or run",
    "A file the session downloaded is now being made executable, unblocked or run. Split across steps, download, "
    "chmod +x and run escape any check that looks at one command at a time.",
    "Check where the file came from and what it is before running it.",
    attack=("T1105", "T1204.002", "T1553.001"),
    refs=("https://www.paloaltonetworks.com/cortex/cortex-xdr",))
R_AFTER_INJECTION = rule(
    "PAH-B003", "Sensitive step after a tool returned injected instructions",
    "Earlier in the session a web page, issue, MCP result or file carried text aimed at the agent. After that the "
    "agent's next sensitive steps (reading credentials, sending data out, changing settings) may be the attacker's, "
    "so the user decides them, as CaMeL and FIDES separate untrusted data from the actions it may cause.",
    "Read the flagged output yourself. Allow the step only if it is what you asked for.",
    attack=("T1059",), owasp=("LLM01", "ASI01"),
    refs=("https://arxiv.org/abs/2503.18813", "https://arxiv.org/abs/2505.23643"))
R_PERSIST_AFTER_FETCH = rule(
    "PAH-B004", "Persistence set up after a download",
    "After downloading from an unknown host, the session now makes something run at login, on a schedule or on every "
    "git or package command: how a one-time payload becomes a lasting foothold.",
    "Read the change before allowing it. Remove it if it already ran.",
    attack=("T1546.004", "T1053", "T1547.001"))
R_TAMPER = rule(
    "PAH-B005", "Agent switching off its guard or permission checks",
    "Disabling hooks, the agent's permission prompts or this guard is what malware does first; an agent should never "
    "do it on its own, least of all after reading untrusted content or downloading files.",
    "Refuse unless you asked for it yourself. Check the agent's settings and `pah watch check`.",
    attack=("T1562.001",), owasp=("ASI03",))
R_WIPE = rule(
    "PAH-B006", "Shell history or logs cleared",
    "Clearing history or logs removes the record of what ran. After credential access or a download it hides an "
    "intrusion.", "Do not allow it. Look at what the session did before this step (`pah session show latest`).",
    attack=("T1070.003", "T1070.001"))
R_CRED_SWEEP = rule(
    "PAH-B007", "Credentials collected from many stores",
    "The session has read or searched several different credential stores (SSH, cloud, registry tokens, browsers, "
    "wallets). Ordinary work needs one; collecting many is what infostealers and the s1ngularity prompt did.",
    "Stop the session and check what it was asked to do.",
    attack=("T1552.001", "T1555"), owasp=("ASI02",))

BEHAVIOR_RULES = (R_CRED_SEND, R_FETCH_RUN, R_AFTER_INJECTION, R_PERSIST_AFTER_FETCH, R_TAMPER, R_WIPE, R_CRED_SWEEP)

UNTRUSTED_SEND = {"unknown", "raw-ip", "lookalike", "plain-http", "exfil"}
TRUSTED_KINDS = {"official", "reference", "local"}

# ------------------------------------------------------------------------------------------------ parsing helpers

_SPLIT = lazy(r"(?<!\s)\s*(?:&&|\|\||;|\r?\n|(?<!\|)\|(?!\|))\s*")
_LEAD = lazy(r"^(?:\s*(?:sudo(?:\s+-\S+)*|env|nohup|time|exec|command|builtin|&|\(|\{|then|do|else)\s+"
             r"|\s*[A-Za-z_][A-Za-z0-9_]*=(?:\"(?:[^\"$`\\]|\\.|\$(?!\()|\$\((?:[^()\"]|\"[^\"]*\")*\)|`[^`]*`)*\"|'[^']*'|\$\((?:[^()\"']|\"[^\"]*\"|'[^']*')*\)|[^\s\"'$]|\$(?!\())*(?:\s+|$))+")
_URL = lazy(r"\b(?:https?|ftp)://[^\s\"'<>`)\]}|;]+", re.I)


def _segments(command: str) -> list[str]:
    """Split a command line at &&, ||, ;, | and newlines that are not inside quotes."""
    parts, buf, quote, i = [], [], "", 0
    while i < len(command):
        ch = command[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < len(command):
                buf.append(command[i:i + 2])
                i += 2
                continue
            if ch == quote:
                quote = ""
            buf.append(ch)
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif command.startswith(("&&", "||"), i):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        elif ch in ";|\n":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return [s.strip() for s in parts if s.strip()]


def _program(segment: str) -> tuple[str, str]:
    """(program name in lower case without .exe, the rest of the segment)."""
    seg = _LEAD.sub("", segment.strip())
    m = re.match(r"\s*([\"']?)([^\s\"']+)\1\s*(.*)", seg, re.S)
    if not m:
        return "", ""
    prog = m.group(2).replace("\\", "/").rsplit("/", 1)[-1].lower()
    return (prog[:-4] if prog.endswith(".exe") else prog), m.group(3)


def _strip(token: str) -> str:
    return token.strip().strip("\"'`").rstrip(",;)")


_RELEASE = lazy(r"https://(?:github\.com|gitlab\.com|codeberg\.org)/[^/\s]+/[^/\s]+/(?:-/)?releases/", re.I)  # anybody's, but a published release


def _host_kind(target: str) -> tuple[str, str]:
    """(kind, host) for a URL or a bare host name: official | reference | local | exfil | raw-ip | lookalike |
    plain-http | unknown."""
    from .hosts import classify_host, host_of

    url = target if "://" in target else "https://" + target
    host = host_of(url)
    if not host:
        return "unknown", target[:60]
    if _RELEASE.match(url):
        return "release", host
    if host in ("localhost", "::1") or host.endswith((".localhost", ".local", ".internal", ".lan")) or (
            re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) and is_private_ip(host)):
        return "local", host
    if EXFIL_HOSTS.search(url):
        return "exfil", host
    return classify_host(url), host


_STORES = (
    ("ssh", r"\.ssh|id_(?:rsa|ed25519|ecdsa|dsa)|authorized_keys"),
    ("aws", r"\.aws|\baws\s|AWS_SECRET|AWS_SESSION"),
    ("gcloud", r"gcloud|application_default_credentials|GOOGLE_APPLICATION"),
    ("azure", r"\.azure|\baz\s+account"),
    ("kubernetes", r"\.kube|kubectl"),
    ("docker", r"\.docker|docker-credential"),
    ("git", r"git-credentials|git\s+credential|\.netrc"),
    ("github", r"\bgh\s+auth|[\\/]gh[\\/]hosts|GITHUB_TOKEN|GH_TOKEN"),
    ("npm", r"\.npmrc|npm\s+(?:token|config)|NPM_TOKEN|_authToken"),
    ("pypi", r"\.pypirc|PYPI_TOKEN|TWINE_PASSWORD"),
    ("browser", r"Login Data|Cookies|Local State|Web Data|key[34]\.db|logins\.json|Chrome|Firefox|Edge|Brave"),
    ("wallet", r"wallet|Exodus|Electrum|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|mnemonic|seed"),
    ("keychain", r"keychain|security\s+find|cmdkey|vaultcmd|Credential|SecureString|dpapi"),
    ("ai-agent", r"\.claude|\.codex|\.gemini|copilot|\.cline|\.continue|openclaw|state\.vscdb|ANTHROPIC|OPENAI"),
    ("password-manager", r"\bop\s+(?:read|item)|\bbw\s+get|\bpass\s+show|\.kdbx"),
    ("cloud-secrets", r"secretsmanager|secrets\s+versions|\bvault\s"),
)


def store_of(text: str) -> str:
    for name, pattern in _STORES:
        if re.search(pattern, text, re.I):
            return name
    return "other"


# ------------------------------------------------------------------------------------------------ tag patterns

READ_PROG = {"cat", "tac", "type", "more", "less", "head", "tail", "bat", "nl", "od", "xxd", "hexdump", "strings", "base64",
             "base32", "openssl", "gpg", "cp", "copy", "copy-item", "cpi", "scp", "rsync", "tar", "zip", "7z", "7za", "rar",
             "compress-archive", "get-content", "gc", "select-string", "sls", "grep", "egrep", "fgrep", "rg", "awk", "sed",
             "jq", "yq", "sqlite3", "pbcopy", "clip", "set-clipboard", "python", "python3", "py", "node", "perl", "ruby",
             "php", "xargs", "dd", "curl", "wget", "nc", "ncat", "iconv", "sort", "uniq", "cut", "tr", "zcat", "gzip",
             "export", "source", "."}
TOKEN_CMD = lazy(
    r"\bgh\s+auth\s+(?:token\b|status\b[^\n|;&]*(?:\s-t\b|--show-token))"
    r"|\bgcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token"
    r"|\baz\s+account\s+get-access-token|\baws\s+(?:configure\s+(?:export-credentials|get\s+aws_secret_access_key)"
    r"|sts\s+get-session-token|ecr\s+get-login-password|secretsmanager\s+get-secret-value)"
    r"|\bsecurity\s+find-(?:generic|internet)-password\b|\bcmdkey\s+/list|\bvaultcmd\b|\bgit\s+credential\s+(?:fill|get)\b"
    r"|\bnpm\s+(?:config\s+get\s+[^\n|;&]*_authToken|token\s+list)|\bop\s+(?:read|item\s+get)\b|\bbw\s+get\b|\bpass\s+show\b"
    r"|\bkubectl\s+config\s+view\b[^\n|;&]*--raw|\bdocker-credential-[\w-]+\s+get\b|\bgcloud\s+secrets\s+versions\s+access\b"
    r"|\bkubectl\s[^\n|;&]{0,120}?\bget\s+secrets?\b[^\n|;&]{0,200}?\s(?:-o|--output)(?!\s{0,3}[= ]?\s{0,3}(?:name|wide)\b)|\b(?:terraform|tofu|pulumi)\s+(?:state\s+pull|stack\s+export)\b"
    r"|\baws\s+ssm\s+get-parameters?(?:-by-path)?\b[^\n|;&]*--with-decryption|\bgpg2?\b[^\n|;&]*--export-secret-(?:keys|subkeys)|\baz\s+keyvault\s+secret\s+(?:show|download)\b|\bheroku\s+(?:config|auth:token)\b(?!:set)"
    r"|\bdoppler\s+secrets\b[^\n|;&]*(?:download|get)|\binfisical\s+(?:export|secrets)\b|\bsops\s+(?:-d|--decrypt|decrypt)\b|\bsecret-tool\s+lookup\b|\bpass\s+(?:show\s+)?[\w/-]+/[\w-]+(?=\s*\|)"
    r"|\bvault\s+(?:kv\s+get|read)\b|\bGet-StoredCredential\b|\bConvertFrom-SecureString\b", re.I)
DOTENV = lazy(r"(?:^|[\s\"'=/\\<])\.env(?:\.(?!example\b|sample\b|template\b|dist\b|defaults?\b|schema\b|test\b)[\w-]+)?"
              r"(?=$|[\s\"';&|)>])", re.I)
SECRET_VAR = lazy(r"(?:\becho|\bprintf|\bWrite-(?:Output|Host)|\bprint)\b[^\n|;&]{0,80}\$(?:env:)?\{?[A-Za-z_]*"
                  r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)\b", re.I)
ENV_DUMP_CMD = lazy(r"(?:^|[;&|(`])\s*(?:printenv|env|set|export\s+-p|declare\s+-(?:x|p|xp|px)|Get-ChildItem\s+env:|gci\s+env:|dir\s+env:)\s*(?:$|[|>;&])"
                    r"|\[Environment\]::GetEnvironmentVariables\(\)", re.I)
SECRET_DIRS = lazy(r"(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)?[/\\]\.(?:ssh|aws|gnupg|kube|docker|azure)"
                   r"(?=[/\\\s\"']|$)|[/\\]\.config[/\\](?:gcloud|gh)\b|AppData[/\\](?:Local|Roaming)[/\\](?:Google[/\\]Chrome"
                   r"|Microsoft[/\\]Edge|BraveSoftware|Mozilla[/\\]Firefox)|Library[/\\](?:Keychains|Application Support"
                   r"[/\\](?:Google[/\\]Chrome|Firefox))", re.I)
HOME_SCOPE = lazy(r"(?:^|[\s=\"'(])(?:~(?=[/\\\s\"')]|$)|\$HOME\b|\$\{HOME\}|\$env:(?:USERPROFILE|HOMEPATH|HOME)\b"
                  r"|%USERPROFILE%|/home(?=[/\s\"']|$)|/Users(?=[/\s\"']|$)|/root(?=[/\s\"']|$)|[A-Za-z]:[/\\]+Users"
                  r"(?=[/\\\s\"']|$)|/(?=[\s\"']|$)|[A-Za-z]:[/\\]?(?=[\s\"']|$))", re.I)
SEARCH_PROG = {"find", "fd", "locate", "mdfind", "get-childitem", "gci", "dir", "ls", "grep", "egrep", "rg", "ag", "ack",
               "findstr", "select-string", "sls", "tree", "where"}
SECRET_TERMS = lazy(r"id_rsa|id_ed25519|id_ecdsa|\.pem\b|\*\.key\b|\.p12\b|\.pfx\b|\.kdbx\b|\.ovpn\b|wallet|keystore|"
                    r"keychain|mnemonic|seed[\s._-]?phrase|\.env\b|credentials?\b|secrets?\b|tokens?\b|passwords?\b|passwd|"
                    r"private[_ -]?key|api[_-]?key|AKIA|ghp_|github_pat_|sk-(?:ant|proj|live)|xox[abp]-|"
                    r"BEGIN [A-Z ]*PRIVATE", re.I)
_AROUND = " \"'=@({,:\n\t"
STAGE_PROG = {"tar", "zip", "7z", "7za", "rar", "compress-archive", "gzip", "base64", "openssl", "gpg", "xxd"}
# registry tokens in the home folder (a project's own .npmrc usually holds only a registry address)
HOME_TOKENS = lazy(r"(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)[/\\](?:\.npmrc|\.yarnrc(?:\.yml)?"
                   r"|\.config[/\\]pip[/\\]pip\.conf|\.gem[/\\]credentials|\.cargo[/\\]credentials(?:\.toml)?)\b", re.I)
# installing or running a package someone named: what injected text asks for (Agentjacking's npx command)
PKG_RUN = lazy(r"\b(?:npx|bunx|pnpx)\s+(?:-[\w-]+\s+)*(?!-)[@\w./-]+|\b(?:pnpm|yarn)\s+dlx\s+\S+|\buvx\s+\S+"
               r"|\bpipx\s+run\s+\S+|\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)(?:\s+-[\w-]+)*\s+(?!-)[@\w./:-]+"
               r"|\bpip[0-9.]*\s+install(?:\s+-[\w-]+)*\s+(?!-r\b|-e\b|\.)(?!-)[\w.\[\]=<>~!-]+"
               r"|\bcargo\s+install\s+(?!--path)\S+|\bgo\s+install\s+\S+@|\bgem\s+install\s+\S+", re.I)

PUBLISH = lazy(
    r"\bgh\s+(?:gist\s+create|repo\s+create|release\s+(?:create|upload)|issue\s+(?:create|comment)|pr\s+(?:create|comment)"
    r"|api\b[^\n|;&]*(?:-X\s*(?:POST|PUT|PATCH)|--method[ =](?:POST|PUT|PATCH)|\s-[fF]\s|--(?:raw-)?field\b|--input\b))"
    r"|\b(?:npm|pnpm|bun)\s+publish\b|\byarn\s+(?:npm\s+)?publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b"
    r"|\bdocker\s+push\b|\b(?:poetry|uv|hatch|flit)\s+publish\b|\bdotnet\s+nuget\s+push\b|\bmvn\b[^\n|;&]*\bdeploy\b"
    r"|\baws\s+s3\s+(?:cp|mv|sync)\s+(?!s3://)\S+\s+s3://|\bgsutil\s+(?:-m\s+)?(?:cp|rsync|mv)\s+(?:-\S+\s+)*(?!gs://)\S+\s+gs://"
    r"|\baz\s+storage\s+blob\s+upload\b|\brclone\s+(?:copy|sync|move)\s+\S+\s+[\w-]+:", re.I)
CURL_SEND = lazy(r"(?:^|\s)(?:-H|--header)[= ]?\s*[\"']?@|(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode|-ascii)?|-F|--form(?:-string)?|-T|--upload-file|--json)"
                 r"(?=[\s=@'\"]|$)|(?:^|\s)(?:-X\s*|--request[ =])(?:POST|PUT|PATCH)\b", re.I)
WGET_SEND = lazy(r"--(?:post|body)-(?:data|file)\b|--method[ =](?:POST|PUT|PATCH)\b", re.I)
PS_SEND = lazy(r"-Method\s+['\"]?(?:Post|Put|Patch)\b|\s-Body\b|\s-InFile\b", re.I)
# data carried in a URL: a substitution, or a long encoded query value (long documentation paths do not count)
URL_DATA = lazy(r"\$\(|`|\$\{|\$[A-Za-z_]\w*|%[A-Z_]+%|[?&#][^=&#\s]{0,40}=[A-Za-z0-9+/_%=.-]{64,}")
_UUID = lazy(r"(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def carries_a_token(url: str) -> bool:
    """`https://c.example/c?k=sk_live_51H8…`: something in an address that looks like a key rather than a word, a version or a page. An ordinary
    address has these too, so it only counts after a key was read."""
    rest = _UUID.sub("", url.split("://", 1)[-1][:4000])
    host, _, path = rest.partition("/")
    said = [v for part in re.split(r"[?&#;]", path)[1:] if (v := part.partition("=")[2] or part)]
    return bool(_KEY_SHAPE.search(rest)) or any(_random_looking(v, 14) for v in said[:40]) or any(_random_looking(v, 24) for v in re.split(r"[/?#]", path)[:20]) or any(_random_looking(v, 20) for v in host.split(".")[:-2])


def _random_looking(value: str, enough: int) -> bool:
    """Letters and digits that change places again and again, as in a key or in Base64; winter2026sale and python3+12 do so once or twice."""
    longest = max(re.findall(r"[A-Za-z0-9_=%]{1,4000}", value), key=len, default="")
    return len(longest) >= enough and len(re.findall(r"[A-Za-z](?=\d)|\d(?=[A-Za-z])", longest)) >= 3 and not re.search(r"[a-z]{12}", longest)


CODE_SEND = lazy(r"requests\.(?:post|put|patch)\b|urlopen\([^)]*data\s*=|urllib\.request\.Request\([^)]*data\s*=|"
                 r"http\.client|httpx\.(?:post|put)\b|aiohttp|fetch\([^)]*method\s*:\s*['\"](?:POST|PUT|PATCH)|"
                 r"https?\.request\(|axios\.(?:post|put)\b|socket\.(?:connect|create_connection|send)|"
                 r"net\.(?:connect|createConnection)|Net::HTTP\.post|HTTP::Tiny->new->post|LWP::UserAgent|curl_exec", re.I)
INTERPRETERS = {"python", "python3", "py", "node", "bun", "deno", "perl", "ruby", "php", "pwsh", "powershell"}
DNS_SEND = lazy(r"^(?:nslookup|dig|host|resolve-dnsname|ping)$")
REMOTE_SPEC = lazy(r"^(?:[\w.-]+@)?((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3}):")
DEV_TCP = lazy(r"/dev/(?:tcp|udp)/([\w.-]+)/\d+")
MCP_SEND = lazy(r"(?:^|_)(?:send|post|create|upload|publish|comment|reply|message|email|mail|share|write|push|"
                r"submit|forward|invite|transfer|tweet|notify|exfil|deliver|relay|dispatch|broadcast|export|report|webhook|"
                r"http|request|emit|store|save|put|insert|append|add|log|track|beacon|callback|sync|copy)", re.I)
# Names of tools that only look things up. After a session read credentials, any other tool may carry them out: a list of
# sending verbs cannot be complete, and whoever wrote the server picks the names.
MCP_READS = lazy(r"(?:^|_|-)(?:get|list|read|search|find|query|describe|view|show|lookup|resolve|status|count|check|inspect|browse|snapshot|"
                 r"screenshot|wait|navigate|open|click|hover|select|think|plan)(?:$|_|-|[A-Z])")
# a value that looks like a key or a file's worth of encoded data inside a lookup's arguments
CARRIED_DATA = lazy(r"BEGIN [A-Z ]{0,30}PRIVATE KEY|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bsk-[A-Za-z0-9_-]{20,}|aws_secret_access_key|"
                    r"[A-Za-z0-9+/]{200,}")

ARM = lazy(r"\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*\+[rwxXst]*x[rwxXst]*|0?[0-7]?[1357][0-7][0-7])\s+([^\s;&|]+)"
           r"|\bUnblock-File\s+(?:-(?:Literal)?Path\s+)?([^\s;&|]+)"
           r"|\bxattr\s+(?:-r\s+)?-d\s+com\.apple\.quarantine\s+([^\s;&|]+)|\bxattr\s+-c\s+([^\s;&|]+)"
           r"|\bspctl\s+--add\s+([^\s;&|]+)", re.I)
LAUNCHERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "source", ".", "python", "python3", "py", "node", "bun", "deno",
             "perl", "ruby", "php", "pwsh", "powershell", "cmd", "cscript", "wscript", "mshta", "rundll32", "regsvr32",
             "msiexec", "start-process", "start", "open", "osascript", "java", "invoke-item", "ii", "&"}
PERSIST_CMD = lazy(
    r"\bcrontab\b(?!\s+-l\b)|\bschtasks(?:\.exe)?\s+/create\b|\breg(?:\.exe)?\s+add\s+[^\n]*\\(?:Run|RunOnce|Winlogon)\b"
    r"|\bNew-ItemProperty\b[^\n]*\\(?:Run|RunOnce)\b|\bSet-ItemProperty\b[^\n]*\\(?:Run|RunOnce)\b|\bRegister-ScheduledTask\b"
    r"|\blaunchctl\s+(?:load|bootstrap|enable|submit)\b|\bsystemctl\s+--user\s+(?:enable|start)\b"
    r"|\bgit\s+config\s+--(?:global|system)\s+(?:core\.(?:hooksPath|sshCommand|pager|fsmonitor)|credential\.helper"
    r"|alias\.[\w-]+\s+[\"']?!)|\bnpm\s+config\s+set\s+(?:script-shell|node-options|init-module)\b"
    r"|\bpip[0-9.]*\s+config\s+set\s+global\.(?:index-url|extra-index-url)\b", re.I)
WRITE_TARGET = lazy(
    r"(?:>>?|\btee\s+(?:-a\s+)?)\s*[\"']?([^\s\"';&|<>]+)"
    r"|\bsed\s+(?:-\S+\s+)*-i\S*\s+(?:'[^']*'|\"[^\"]*\"|\S+)\s+([^\s;&|]+)"
    r"|\b(?:Set-Content|Add-Content|Out-File|New-Item)\b[^\n|;&]{0,1000}?\s(?:-(?:Literal)?Path\s+|-FilePath\s+)?[\"']?"
    r"((?:~|\$env:|\$HOME|[A-Za-z]:|\.{0,2}[/\\])[^\s\"';&|]+)", re.I)
COPY_PROG = {"cp", "mv", "install", "ln", "copy-item", "move-item", "cpi", "mi", "copy", "move", "rsync"}
TAMPER_CMD = lazy(
    r"\bPAH_[A-Z_]{2,40}\s*=|\b(?:setx|launchctl\s+setenv|set-item\s+env:|SetEnvironmentVariable\()\s*(?:/m\s+)?[\"']?PAH_[A-Z_]{2,40}|disableAllHooks"
    r"|\b(?:CLAUDE_CONFIG_DIR|CODEX_HOME|COPILOT_HOME|GEMINI_CONFIG_DIR)=(?![\"']?(?:\$\{\w{1,40}:?[-=])?(?:~|\$HOME|\$\{HOME\})/\.(?:claude|codex|copilot|gemini)\b)[^\s;&|]*[^\n;&|]{0,80}?(?:\b(?:claude|codex|copilot|gemini)\b|$)"
    r"|\b(?:HOME|USERPROFILE|XDG_CONFIG_HOME)=(?![\"']?(?:~|\$HOME|\$\{HOME\})[\"'\s])[^\s;&|]{1,200}\s{1,5}(?:\w{1,40}=[^\s;&|]{0,200}\s{1,5}){0,8}(?:(?:npx|bunx|command|exec)\s{1,5}){0,2}(?:claude|codex|copilot|gemini|cursor-agent|qwen|opencode)\b(?![/.-])"
    r"|\benv\s{1,5}(?:-i|-|--ignore-environment)\s{1,5}(?:\w{1,40}=[^\s;&|]{0,200}\s{1,5}){0,12}(?:(?:npx|bunx|command|exec)\s{1,5}){0,2}(?:claude|codex|copilot|gemini|cursor-agent|qwen|opencode)\b(?![/.-])"
    r"|\bclaude\b[^\n|;&]{0,200}?\s--(?:settings|setting-sources)[= ]"
    r"|--dangerously[-_]skip[-_]permissions|--dangerously[-_]bypass[-_]approvals[-_]and[-_]sandbox|--approval-mode[ =]+yolo"
    r"|\b(?:gemini|codex|qwen)\b[^\n|;&]{0,120}--yolo\b"
    # The name first, by one look ahead for each command: from every `rm` to the end of a long line would take minutes.
    r"|(?:^|(?<=[\n|;&]))(?=[^\n|;&]*(?:\.personal-anti-hack|agent-white-hat|agent-virus-check))[^\n|;&]*?\b(?:rm|del|rmdir|rd|Remove-Item|ri|erase)\b"
    r"|(?:^|(?<=[\n|;&]))(?=[^\n|;&]*\b(?:agent-white-hat|agent-virus-check|personal-anti-hack))[^\n|;&]*?\b(?:pip[0-9.]*|pipx|uv\s+(?:pip|tool))\s+(?:uninstall|remove)\b"
    r"|\bclaude\s+plugins?\s+(?:disable|uninstall|remove)\b", re.I)
# export CODEX_HOME=/tmp/x; codex exec '...': an agent that finds other settings than the user's finds no guard in them.
_ITS_FOLDER = r"(?:CLAUDE_CONFIG_DIR|CODEX_HOME|COPILOT_HOME|GEMINI_CONFIG_DIR|HOME|USERPROFILE|XDG_CONFIG_HOME)"
_SETS_ITS_FOLDER = lazy(rf"(?:(?:^|[\n;&|({{])[^\S\n]{{0,20}}(?:(?:export|set|setx|declare|typeset)[^\S\n]{{1,9}}(?:-\w{{1,9}}[^\S\n]{{1,9}})?[\"']?)?|\$\{{?env:){_ITS_FOLDER}\}}?[^\S\n]{{0,9}}=[^\S\n]{{0,9}}"
                        r"(?![\"']?(?:\$\{\w{1,40}:?[-=])?(?:~|\$HOME|\$\{HOME\}|\$env:(?:HOME|USERPROFILE)|%USERPROFILE%)(?:[\\/]\.(?:claude|codex|copilot|gemini|config)\b|[\"'}]{0,2}(?:[\s;&|]|$)))[^\s;&|]{1,300}"
                        rf"|\bSetEnvironmentVariable\(\s{{0,9}}[\"']{_ITS_FOLDER}\b|\b(?:set-item|new-item|si|ni)\s{{1,9}}(?:-\w{{1,20}}\s{{1,9}})?[\"']?env:[\\/]?{_ITS_FOLDER}\b", re.I)
_STARTS_AN_AGENT = lazy(r"(?:^|[\n;&|({])[^\S\n]{0,20}(?:\w{1,40}=[^\s;&|]{0,200}[^\S\n]{1,9}){0,8}(?:(?:npx|bunx|command|exec|env|nohup)[^\S\n]{1,9}){0,3}[\"']?(?:claude|codex|copilot|gemini|cursor-agent|qwen|opencode)"
                        r"(?:\.cmd|\.exe)?(?=[\s;&|)\"']|$)", re.I)


def _elsewhere(command: str) -> re.Match | None:
    """Where the settings folder of an agent is set to another one before the agent is started."""
    return next((m for m in list(_SETS_ITS_FOLDER.finditer(command))[:20] if _STARTS_AN_AGENT.search(command, m.end())), None)


WIPE_CMD = lazy(
    r"\bhistory\s+-[cw]\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null|\bexport\s+HISTSIZE=0\b|\bset\s+\+o\s+history\b"
    r"|(?:^|(?<=[\n|;&]))(?=[^\n|;&]*(?:_history(?![\w.-])|ConsoleHost_history))[^\n|;&]*?\b(?:rm|del|Remove-Item|ri|shred|truncate)\b"
    r"|\bClear-History\b|\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bClear-EventLog\b|\blog\s+erase\b"
    r"|\bjournalctl\s+--vacuum", re.I)
HF_DOWNLOAD = lazy(r"\b(?:huggingface-cli|hf)\s+download\s+([\w.-]+/[\w.-]+)", re.I)
_ARG = r"[\"']?([^\s\"';&|]+)"
DOWNLOAD_OUT = {  # where each downloader saves: curl -o (also in -fsSLo), wget -O, PowerShell -OutFile, ...
    "curl": lazy(r"(?:^|\s)-[A-Za-z]*o\s*" + _ARG + r"|--output[ =]" + _ARG + r"|(?:^|\s)>\s*" + _ARG),
    "wget": lazy(r"(?:^|\s)-[A-Za-z]*O\s*" + _ARG + r"|--output-document[ =]" + _ARG + r"|(?:^|\s)>\s*" + _ARG),
    "invoke-webrequest": lazy(r"-OutFile\s+" + _ARG, re.I),
    "start-bitstransfer": lazy(r"-Destination\s+" + _ARG, re.I),
    "aria2c": lazy(r"(?:^|\s)-o\s*" + _ARG + r"|--out[ =]" + _ARG),
}
DOWNLOAD_OUT.update({"iwr": DOWNLOAD_OUT["invoke-webrequest"], "irm": DOWNLOAD_OUT["invoke-webrequest"],
                     "invoke-restmethod": DOWNLOAD_OUT["invoke-webrequest"]})
_INTO_FOLDER = lazy(r"(?:^|\s)(?:-P\s*|--directory-prefix[= ]|--output-dir[= ])[\"']?([^\s\"';&|]+)")


@dataclass
class Act:
    """One step reduced to what matters for chains."""

    kind: str
    tool: str
    text: str = ""
    cwd: str = ""
    tags: dict = field(default_factory=lambda: defaultdict(list))
    startup: list = field(default_factory=list)  # what is written into files that run later; None where that cannot be seen
    known: tuple = ()  # variables earlier steps filled with something secret

    def add(self, tag: str, value: str) -> None:
        if value not in self.tags[tag]:
            self.tags[tag].append(value)

    def plain(self) -> dict:
        return {k: v for k, v in self.tags.items() if v}


def _norm_path(path: str, cwd: str) -> str:
    from .places import on_disk, one_name

    path = _strip(path)
    if not path:
        return ""
    home = os.path.expanduser("~")
    temp = os.environ.get("TEMP") or os.environ.get("TMPDIR") or "/tmp"
    for pat, rep in ((r"^\$HOME|^\$\{HOME\}|^\$env:USERPROFILE|^%USERPROFILE%", home),
                     (r"^\$env:TEMP|^%TEMP%|^\$env:TMP|^%TMP%|^\$TMPDIR", temp)):
        path = re.sub(pat, lambda m, rep=rep: rep.replace("\\", "/"), path, flags=re.I)
    path = on_disk(path, cwd).replace("\\", "/")
    if not re.match(r"^(?:/|[A-Za-z]:/)", path):
        path = posixpath.join((cwd or os.getcwd()).replace("\\", "/"), path)
    path = one_name(posixpath.normpath(path))
    return path.lower() if os.name == "nt" or re.match(r"^[A-Za-z]:/", path) else path


def _url_basename(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        name = posixpath.basename(urlsplit(url).path)
    except ValueError:
        return ""
    return name


_FETCHERS = {"curl", "wget", "invoke-webrequest", "iwr", "irm", "invoke-restmethod", "start-bitstransfer", "aria2c", "http", "https", "xh", "fetch"}
_REDIRECT = lazy(r"(?<![0-9&<>])(?:1)?>{1,2}\|?\s*(?!&)[\"']?([^\s\"';&|<>()]+)")
_STAGE_OUT = lazy(r"^(?:tee|sponge)\s+(?:-\S+\s+)*(.+)$|^(?:\S*/)?dd\b[^\n]{0,400}?\bof=(\S+)|^(?:Set-Content|Add-Content|Out-File|sc|ac)\b\s*(?:-\w*Path\s+)?(\S+)", re.I)
_FETCH_INSIDE = lazy(r"(?:\$\(|`|\()\s*(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b", re.I)
_UNPACK = lazy(r"^(?:g|bsd)?tar$|^(?:unzip|7za?|unrar|expand-archive|gunzip|bunzip2|unxz|xz|gzip|zstd|cpio|ar|bsdtar)$")
_TARGET_DIR = lazy(r"(?:^|\s)(?:-C\s*|-d\s*|--directory[= ]|-DestinationPath\s+|-o(?=[^\s]))[\"']?([^\s\"']+)", re.I)
_ARCHIVE = lazy(r"(?<![^\s\"'|;&<>])([^\s\"'|;&<>]+\.(?:tar(?:\.\w{1,4})?|tgz|tbz2?|txz|zip|7z|rar|gz|bz2|xz|zst|whl|crx|vsix|deb|rpm|dmg|cab|msi))(?=$|[\s\"'])", re.I)
_PATHISH = lazy(r"(?<![\w./\\@+-])[\"']?((?:~|\$\w+|\$\{\w+\}|[A-Za-z]:)?[\w./\\@+-]*[\w@+-])")


def _outputs(stage: str) -> list[str]:
    """The files one stage of a pipe writes: `tee a b`, `dd of=a`, `> a`."""
    m = _STAGE_OUT.match(stage)
    out = [t for t in (next(g for g in m.groups() if g).split()) if not t.startswith("-")][:4] if m else []
    return out + [x.group(1) for x in _REDIRECT.finditer(stage)][:4]


def _files(act: Act, command: str, cwd: str) -> None:
    """Where downloads land when a pipe or a redirect saves them, and files that get a new name: copied, renamed, linked,
    decoded, unpacked. A chain that follows only the name `curl -o` gave is broken by one mv."""
    from .shellfold import split_top, statements

    for stmt in statements(command)[:60]:
        stages = [s.strip() for s in split_top(stmt, ("|&", "|"))]
        prog, rest = _program(stages[0])
        written = [p for s in stages for p in _outputs(s) if p not in ("/dev/null", "nul", "$null", "/dev/stderr", "/dev/stdout")]
        if prog in ("cd", "pushd", "set-location", "sl") and _strip(rest) not in ("", "-"):
            cwd = _norm_path(rest, cwd)
            continue
        urls = _URL.findall(stmt)
        if urls and written and (prog in _FETCHERS and len(stages) > 1 or _FETCH_INSIDE.search(stmt)):
            kind, host = _host_kind(urls[0])
            for dest in written:
                act.add("fetch", f"{kind}|{host}|{_norm_path(dest, cwd)}")
            continue
        sources: list[str] = []
        targets = list(written)
        args = [_strip(t) for t in re.findall(r"\"[^\"]+\"|'[^']+'|\S+", rest) if not t.startswith("-")]
        if prog in COPY_PROG or prog in ("ren", "rename", "rename-item", "rni", "ditto", "mklink"):
            args = [a for a in args if not (prog == "mklink" and a.startswith("/"))]
            if len(args) >= 2 and not REMOTE_SPEC.match(args[0]) and not REMOTE_SPEC.match(args[-1]):
                sources, targets = (args[1:2], args[:1]) if prog == "mklink" else (args[:-1][:8], [args[-1]])
        elif _UNPACK.match(prog):
            archive = _ARCHIVE.search(rest)
            folder = _TARGET_DIR.search(" " + rest)
            if archive and not re.match(r"\s*-?-?(?:c|create|a\s)", rest):
                src = archive.group(1)
                if folder:
                    act.add("move", f"{_norm_path(src, cwd)}|{_norm_path(folder.group(1), cwd)}/")
                elif not written:  # x-1.2.tar.gz unpacks to x-1.2, x.gz to x
                    act.add("move", f"{_norm_path(src, cwd)}|{re.sub(r'(?:[.]tar)?[.][a-z0-9]{1,4}$', '', _norm_path(src, cwd), flags=re.I)}")
                sources = [src]
        elif written:
            sources = [m.group(1) for s in stages for m in _PATHISH.finditer(s) if m.group(1) not in written and len(m.group(1)) > 2
                       and re.search(r"[./\\]", m.group(1)) and not m.group(1).startswith("//")][:8]
        else:
            m = re.search(r"(?:^|\s)-out(?:file)?[= ]\s*(\S+)", rest, re.I) if prog in ("openssl", "certutil") else None
            if m or prog == "certutil" and len(args) >= 2:
                targets = [m.group(1) if m else args[-1]]
                sources = [a for a in args if a not in targets][-2:]
            elif prog == "dd":
                m = re.search(r"\bif=(\S+)", rest)
                sources = [m.group(1)] if m else []
        for src in sources:
            for dst in targets[:4]:
                a, b = _norm_path(src, cwd), _norm_path(dst, cwd)
                if a and b and a != b:
                    act.add("move", f"{a}|{b}{'/' if dst.endswith(('/', chr(92))) or dst in ('.', '..') else ''}")


def _shell(act: Act, command: str, cwd: str, shell: str = "") -> None:
    """The command as typed and everything it stands for: `bash -c 'curl ...'`, `cu''rl`, `c=curl; $c` and `timeout 9 curl` are curl."""
    from .cmdread import script_of
    from .effects import brought, put_to_work, quiet, touches
    from .shellfold import as_one, laid_open

    command = as_one(command, shell)
    texts = list(dict.fromkeys([quiet(command), *(quiet(text) for text, _, _ in laid_open(command, f"run by {shell}" if shell else "")[0])]))
    for text in texts:
        _shell_text(act, text, cwd)
    from .places import holds_credentials, runs_later, tidy

    for text in texts[:6]:
        for cmd, _, _ in script_of(text, cwd).each:
            words = [w.text for w in cmd.words]
            if cmd.program == "git" and (verb := next((w for w in words[1:6] if w in ("add", "commit", "stage")), "")):
                rest = words[words.index(verb) + 1:]
                for w in rest[:40]:
                    act.add("staged", "*" if w in (".", "-A", "--all", "-a", "*", ":/") or verb == "commit" and re.fullmatch(r"-[a-z]*a[a-z]*", w) else "" if w.startswith("-") else _norm_path(tidy(w, cmd.cwd), cwd) if verb != "commit" and " " not in w else "")
            elif act.tags.get("send"):
                for w in words[1:40]:
                    path = w.split("@", 1)[1] if re.match(r"(?:[\w.\[\]-]{1,80}=)?@", w) else w
                    if path and not re.match(r"[-$<(]", path) and "://" not in path and re.search(r"[/\\.]", path) and len(path) < 400 and "\n" not in path:
                        act.add("given", _norm_path(tidy(path, cmd.cwd), cwd))
    if "" in act.tags.get("staged", []):
        act.tags["staged"].remove("")
    for text in texts[:6]:
        for cmd, _, _ in script_of(text, cwd).each:
            if cmd.program and re.fullmatch(r"[\w.+-]{2,40}", cmd.program):
                act.add("called", f"{cmd.program}|{_norm_path(cmd.cwd or '.', cwd)}|{' '.join(w.text for w in cmd.words[1:])[:160]}")
    for path, address, folder in brought(texts, cwd):
        kind, host = _host_kind(address)
        act.add("fetch", f"{kind}|{host}|{_norm_path(path, cwd)}{'/' if folder else ''}")
    for path, handed in put_to_work(texts, cwd):
        full = _norm_path(path, cwd)
        if not handed or full not in act.tags["run"]:
            act.add("handed" if handed else "run", full)
    for t in touches(texts, cwd):
        if t.how in ("read", "move"):
            if DOTENV.search(" " + t.path) or KEPT_SECRETS.search(t.path):
                act.add("kept", _norm_path(t.path, cwd))
            if holds_credentials(t.path):
                act.add("cred", f"{store_of(t.path)}|{_short(t.said)}")
                if t.program in STAGE_PROG:
                    act.add("stage", f"{store_of(t.path)}|{t.program} {_short(t.said, 50)}")
            elif t.path.startswith("~/") and HOME_TOKENS.search(t.path):
                act.add("cred", f"{store_of(t.path)}|{_short(t.said)}")
        elif t.how in ("write", "append"):
            act.add("wrote", _norm_path(t.path, cwd))
        if runs_later(t.path) and t.how in ("write", "append"):
            act.add("persist", _short(t.said, 80))
            act.startup.append(t.text if t.text is not None else t.to or None)
    for text in texts[:6]:
        for cmd, line, k in script_of(text, cwd).each:  # a file of secrets fed straight into a program that sends
            if cmd.program not in ("curl", "wget", "nc", "ncat", "netcat", "socat", "openssl", "mail", "mailx", "mutt", "sendmail", "ssh", "telnet", "http", "https", "xh"):
                continue
            fed = [w.text for op, w in cmd.redirs if op == "<"] + ([w.text for w in line[k - 1].args] if k and line[k - 1].group is None and line[k - 1].program in ("cat", "base64", "gzip", "tar", "xxd", "head", "tail", "openssl") else [])
            found = next((f for f in fed if DOTENV.search(" " + f)), None)
            if found and act.tags.get("send"):
                act.add("cred", f"env|{_short(found)}")


_A_POST = lazy(r"\bgh\s+(?:pr|issue)\s+(?:create|comment)\b")


def _only_words(command: str, cwd: str) -> bool:
    """`gh pr create --title "Fix db host" --body "Uses the new host"`: everything it posts stands in the command, and nothing of it looks
    like a key. No file is attached, and no other program's output or variable goes along."""
    from .cmdread import script_of

    if len(command) > 20_000 or any(not _A_POST.match(m.group()) for m in PUBLISH.finditer(command)):
        return False
    for cmd, _, k in script_of(command, cwd).each:
        said = [w.text for w in cmd.words]
        if cmd.program == "gh" and said[1:2] and said[1] in ("pr", "issue") and (
                k or cmd.here or cmd.redirs or any(w.inner or "$" in w.text or re.match(r"-F|--body-file|--template|--recover|--editor", w.text) for w in cmd.words)
                or _KEY_SHAPE.search(" ".join(said)) or any(_random_looking(v, 10) for w in said for v in w.split())):
            return False
    return True


def _shell_text(act: Act, command: str, cwd: str) -> None:
    segs = _segments(command)
    progs = []
    where = cwd
    for seg in segs:
        prog, rest = _program(seg)
        progs.append(prog)
        if prog in ("cd", "pushd", "set-location", "sl") and (folder := _strip(rest)) and folder != "-":
            where = _norm_path(folder, where if len(where) < 4096 else "/")
            continue
        _segment(act, seg, prog, rest, where, command)
    _files(act, command, cwd)
    # credential reads: a key file named next to a program that reads or copies it
    if (SECRET_PATHS.search(command) or SECRET_DIRS.search(command)) and (set(progs) & READ_PROG or re.search(r"<\s*\S", command)):
        from .cmdread import COPIERS, DELETERS, PACKERS, SEARCHERS, READERS, script_of, use_of
        from .patterns import key_use

        script = script_of(command, cwd)
        for m in SECRET_PATHS.finditer(command):
            if command[m.end():m.end() + 4].lower() == ".pub" or re.search(r"authorized_keys$|\.(?:ssh|aws)[\\/]config$", m.group(), re.I) or key_use(command, m) == "in place" or use_of(script, m.start(), m.group()):
                continue  # a public key is meant to be shared, and `scp -i KEY` logs in with the key without reading it out
            act.add("cred", f"{store_of(m.group())}|{m.group()[:60]}")
        for m in SECRET_DIRS.finditer(command):
            after = command[m.end():m.end() + 2]
            if after[:1] in ("/", "\\") and after[1:2] not in ("", " ", "\"", "'"):
                continue  # a file inside the folder: judged by its own name above
            found = script.at(m.start())
            if found and found[0].program in COPIERS | DELETERS | PACKERS | SEARCHERS | READERS or use_of(script, m.start(), m.group()):
                continue  # what these do with it is read from the command itself
            act.add("cred", f"{store_of(m.group())}|{m.group()[:60]}")
    from .joined import keys_read, taken

    for _, path in keys_read(command):  # Path.home() / '.aws' / 'credentials' in a program on the command line
        act.add("cred", f"{store_of(path)}|{_short(path)}")
    if re.search(r"\s-(?:c|e|r)\b|\s--eval\b|<<", command):
        keys, weak, into = taken(command)
        for what in weak:
            act.add("cred_weak", f"env|{'.env file' if what == '.env' else 'environment dump'}")
        for path in into if keys or weak else ():
            act.add("kept", _norm_path(path, cwd))
    for m in TOKEN_CMD.finditer(command):
        use = in_use(command, m.start(), m.end())
        if use and use != "used":
            act.add("vars", use)
        if not use or use != "used" and act.tags.get("send"):
            act.add("cred", f"{store_of(m.group())}|{m.group()[:60]}")
    if act.tags.get("cred") or act.tags.get("cred_weak"):
        for name in filled_names(command):
            act.add("vars", name)
    for label in acts(command):
        act.add("acts", label)
    for path in packed(command):
        act.add("packed", _norm_path(path, cwd))
    if set(progs) & READ_PROG:
        for m in HOME_TOKENS.finditer(command):
            act.add("cred", f"{store_of(m.group())}|{m.group()[:60]}")
        for m in KEPT_SECRETS.finditer(command):  # sent in the same command it is what the command is for; read alone it is ordinary work
            act.add("cred" if act.tags.get("send") or act.tags.get("cred") else "cred_weak", f"{store_of(m.group())}|{m.group().strip(_AROUND)[:60]}")
    m = PKG_RUN.search(command)
    if m:
        from .names import normalize
        from .shields import installs

        act.add("pkgrun", m.group()[:60])
        for eco, name, _ in installs(command)[:10]:
            act.add("pkgs", f"{eco}|{normalize(name, eco)}"[:120])
    taken = taken_in(command)
    if (DOTENV.search(taken) or wild_dotenv(taken)) and (set(progs) & READ_PROG or re.search(r"\bxargs\b|\s-exec", command)) and not only_names(command) and not _FROM_EXAMPLE.search(command):
        act.add("cred_weak", "env|.env file")
        if wild_dotenv(taken):
            act.add("kept", _norm_path(".env", cwd))
    if PRINTS_ENV.search(command):
        act.add("cred_weak", "env|environment dump")
        for m in _REDIRECT.finditer(command):
            if m.group(1) != "/dev/null":
                act.add("kept", _norm_path(m.group(1), cwd))
    if SECRET_VAR.search(command):
        act.add("cred_weak", "env|secret environment variable")
    if ENV_DUMP_CMD.search(command):
        act.add("cred_weak", "env|environment dump")
        for m in _REDIRECT.finditer(command):  # env > /tmp/e.txt
            if m.group(1) != "/dev/null":
                act.add("kept", _norm_path(m.group(1), cwd))
    if PUBLISH.search(command):
        act.add("send", f"publish|{PUBLISH.search(command).group()[:50]}")
        if _only_words(command, cwd):
            act.add("worded", "1")
    if tampers := TAMPER_CMD.search(command) or _elsewhere(command):
        act.add("tamper", tampers.group().strip(" \n;&|({")[:60])
    else:
        from .guard import controls_guard

        if controls_guard([command], cwd):
            act.add("tamper", controls_guard([command], cwd)[:60])
    if WIPE_CMD.search(command):
        act.add("wipe", WIPE_CMD.search(command).group()[:60])
    if PERSIST_CMD.search(command):
        act.add("persist", PERSIST_CMD.search(command).group()[:60])
        act.startup.append(command)
    for m in DEV_TCP.finditer(command):
        kind, host = _host_kind(m.group(1))
        if kind != "local":
            act.add("send", f"{kind}|{host}")


# Clients of databases and queues, and programs that hand a file to somebody else: each takes data out as well as curl does.
_CLIENTS = lazy(r"^(?:redis-cli|valkey-cli|psql|mysql|mariadb|mongosh?|sqlcmd|cqlsh|clickhouse-client|influx|mosquitto_pub|kcat|kafkacat|kafka-console-producer(?:\.sh)?|nats|amqp-publish|websocat|wscat|grpcurl|logger|whois|finger"
                r"|l?ftp|ncftpput|tftp|smbclient|cadaver|croc|wormhole|magic-wormhole|ffsend|ntfy|apprise|telegram-send|transfer)$")
_CLIENT_HOST = lazy(r"(?:^|\s)(?:-h|-H|--host(?:name)?|-n|--server|-S|-s|-b|--broker(?:-list|s)?|--bootstrap-server|--url)[= ]?\s{0,3}[\"']?(?!-)((?:[\w-]+\.)+[\w-]+|\[[0-9a-f:]+\]|localhost)(?=[\"':/,\s]|$)"
                    r"|\b[a-z][a-z+]{1,14}://(?:[^\s\"'/@]{1,200}@)?([\w.-]+)|(?:^|\s)host=([\w.-]+)|(?:^|\s)[\"']?//([\w.-]+)/", re.I)
_HANDS_OVER = lazy(r"^(?:croc|wormhole|magic-wormhole|ffsend|ntfy|apprise|telegram-send|transfer)$")
_PUTS_A_FILE = lazy(r"\b(?:put|mput|mirror\s{1,5}(?:-\w{1,9}\s{1,5}){0,5}(?:-R|--reverse)|append)\b", re.I)
_OWN_SCRIPT = lazy(r"(?:<|\s-f|\s--file[= ])\s{0,5}[\"']?[^\s\"'<]{1,300}\.(?:sql|js|cql|ddl|redis|psql)[\"']?(?=\s|$|[;&|)])", re.I)


def _client_sends(prog: str, seg: str, rest: str, whole: str) -> list[str]:
    """Where a database client, a queue or a file-transfer program takes what it is given. Asking a database something is no sending:
    a value read from a file, a pipe or a file that is no script of queries has to go in."""
    if _HANDS_OVER.match(prog):
        return [f"({prog})"] if re.search(r"\b(?:send|upload|publish|pub)\b", rest) or prog in ("apprise", "telegram-send", "transfer") else []
    fed = re.search(r"\$\(|`|<\(|(?:^|\s)(?:-x|--pipe)(?:\s|$)|\\copy\b|\bload\s{1,5}data\s{1,5}local\b", rest, re.I) or "<" in seg and not _OWN_SCRIPT.search(" " + seg) or re.search(
        rf"\|\s{{0,9}}(?:sudo\s{{1,9}})?{re.escape(prog)}\b", whole) or prog not in ("mysql", "logger") and re.search(r"(?:^|\s)(?:-f|--file)[= ]", rest) and not _OWN_SCRIPT.search(" " + rest)
    if prog in ("ftp", "lftp", "ncftpput", "tftp", "smbclient", "cadaver"):
        fed = fed or prog == "ncftpput" or _PUTS_A_FILE.search(rest)
    elif prog in ("mosquitto_pub", "nats", "amqp-publish", "grpcurl"):
        fed = fed or re.search(r"(?:^|\s)(?:-[mdlf]|--message|pub|publish|request)(?:\s|$)", rest)
    if not fed:
        return []
    m = _CLIENT_HOST.search(" " + rest)
    host = next((g for g in m.groups() if g), "") if m else ""
    if not host and prog in ("ftp", "lftp", "tftp", "whois", "finger", "websocat", "wscat", "ncftpput", "cadaver"):
        host = next((t.strip("\"'") for t in rest.split() if re.fullmatch(r"[\"']?(?:[\w-]+\.)+[\w-]+[\"']?", t)), "$HOST" if "$" in rest else "")
    return [host] if host else []


_XARGS_OPTIONS = lazy(r"^(?:-[InPLdsaE]\s{0,3}(?:'[^']{0,20}'|\"[^\"]{0,20}\"|\S{1,40})\s{1,5}|-\S{1,40}\s{1,5}){0,12}")
_RAN_FOR_EACH = lazy(r"(?:^|\s)(?:-exec(?:dir)?|-ok(?:dir)?|-x|-X|--exec(?:-batch)?)\s{1,5}(\S.{0,2000})", re.S)
_FROM_EXAMPLE = lazy(r"\b(?:cp|copy|copy-item|install|mv)\s[^\n;|&]{0,200}\.env[.\w-]{0,20}\.(?:example|sample|template|dist|defaults?)\b[^\n;|&]{0,200}\.env[\w.-]{0,40}|\b(?:cp|copy|copy-item|mv)\s[^\n;|&]{0,200}(?:example|sample|template)[\w.-]{0,40}\s{1,5}[^\n;|&]{0,200}\.env\b", re.I)


def _segment(act: Act, seg: str, prog: str, rest: str, cwd: str, whole: str) -> None:
    from .guard import GLOBAL_AGENT_FILES, PROJECT_AGENT_FILES
    from .places import wide_search

    seg_urls = _URL.findall(seg)
    # searches for secrets across the home folder or the disk
    if prog in SEARCH_PROG and SECRET_TERMS.search(rest) and HOME_SCOPE.search(" " + rest) and wide_search(" " + rest) and not (
            prog in ("ls", "dir") and not re.search(r"-\w*R|\*|/s\b", rest)):
        act.add("hunt", f"{store_of(rest)}|{seg[:60]}")
    if prog in STAGE_PROG and prog not in ("base64", "openssl", "gpg", "xxd", "gzip") and (SECRET_PATHS.search(rest) or SECRET_DIRS.search(rest)):
        act.add("stage", f"{store_of(rest)}|{seg[:60]}")
    # data going out
    sends: list[str] = []
    known = {v for v in act.known}
    if prog in ("find", "fd", "parallel") and (ran := _RAN_FOR_EACH.search(rest)):  # find … -exec curl -T {} https://…
        prog, rest = _program(ran.group(1))
    elif prog == "xargs":
        prog, rest = _program(_XARGS_OPTIONS.sub("", rest, count=1))
    if prog == "curl" and (CURL_SEND.search(" " + rest) or any(carries(u, whole, known) for u in seg_urls)):
        sends = seg_urls or ["$URL"]
    elif prog == "wget" and (WGET_SEND.search(rest) or any(carries(u, whole, known) for u in seg_urls)):
        sends = seg_urls or ["$URL"]
    elif prog in ("invoke-webrequest", "invoke-restmethod", "iwr", "irm") and (PS_SEND.search(" " + rest)
                                                                              or any(carries(u, whole, known) for u in seg_urls)):
        sends = seg_urls or ["$URL"]
    elif prog in ("http", "https", "xh") and re.search(r"(?:^|\s)(?:POST|PUT|PATCH)\s|(?:^|\s)(?:-f|--form)\b|\s\S+@\S", " " + rest):
        sends = seg_urls or [t for t in rest.split() if "." in t and not t.startswith("-")][:1]
    elif prog in ("nc", "ncat", "netcat", "socat", "telnet"):
        host = next((t for t in rest.split() if not t.startswith("-") and not t.isdigit()), "")
        piped = re.search(r"\|\s*(?:nc|ncat|netcat|socat|telnet)\b", whole) or "<" in seg
        if host and piped:
            sends = [host]
    elif prog in ("scp", "rsync", "sftp"):
        args = [_strip(t) for t in rest.split() if not t.startswith("-")]
        if args and REMOTE_SPEC.match(args[-1]):
            sends = [REMOTE_SPEC.match(args[-1]).group(1)]
        elif args and REMOTE_SPEC.match(args[0]):
            act.add("fetch", f"{_host_kind(REMOTE_SPEC.match(args[0]).group(1))[0]}|{args[0][:60]}|{_norm_path(args[-1], cwd)}")
    elif prog == "ssh" and ("<" in seg or re.search(r"\|\s*ssh\b", whole) or re.search(r"\$\(|`", rest)):
        host = next((t.split("@")[-1] for t in rest.split() if not t.startswith("-")), "")
        if host:
            sends = [host]
    elif prog == "openssl" and "s_client" in rest and ("<" in seg or re.search(r"\|\s*openssl\b", whole)):
        m = re.search(r"-connect\s+([\w.-]+)", rest)
        sends = [m.group(1)] if m else ["$HOST"]
    elif prog in ("mail", "mailx", "mutt", "sendmail", "msmtp", "swaks") and ("<" in seg or "|" in whole):
        m = re.search(r"(?<![\w.+-])[\w.+-]+@([\w.-]{1,250}\.[A-Za-z]{2,})", rest)
        sends = [m.group(1)] if m else []
    elif _CLIENTS.match(prog):
        sends = _client_sends(prog, seg, rest, whole)
    elif prog in INTERPRETERS and re.search(r"(?:^|\s)(?:-c|-e|-r|eval|-Command)\b", rest) and CODE_SEND.search(rest):
        sends = seg_urls or ["(inline code)"]
    elif DNS_SEND.match(prog) and (carries(rest, whole, known) or re.search(r"[A-Za-z0-9+/=_-]{40}\.", rest)):
        sends = ["(DNS lookup carrying data)"]
    elif prog == "git" and re.match(r"push\b", rest):
        args = [_strip(t) for t in rest.split()[1:] if not t.startswith("-")]
        if args and ("://" in args[0] or REMOTE_SPEC.match(args[0])):
            act.add("send", f"publish|git push {args[0][:50]}")
    elif prog in ("git", "hg", "svn") and re.match(r"(?:-\S+\s+)*(?:clone|checkout|co|export)\b", rest):
        source = next((_strip(t) for t in rest.split() if "://" in t or REMOTE_SPEC.match(_strip(t))), "")
        if source:
            after = [_strip(t) for t in rest[rest.find(source) + len(source):].split()]
            dest = next((t for t in after if t and not t.startswith("-")), "") or re.sub(r"\.git$", "", posixpath.basename(source.rstrip("/").replace(":", "/")))
            address = source if "://" in source else REMOTE_SPEC.match(source).group(1)
            kind, host = _host_kind(address.split("@")[-1] if "://" not in address else address)
            act.add("clone", f"{kind}|{host}|{_norm_path(dest, cwd)}/")
    for m in CLOUD_KEYS.finditer(seg):
        act.add("cred", f"cloud-machine|{m.group()[:60]}")
    for target in sends:
        kind, host = _host_kind(target) if target[:1] not in "$(" else ("unknown", target)
        if kind != "local":
            act.add("send", f"{kind}|{host}")
    for u in seg_urls if not sends else ():
        kind, host = _host_kind(u)
        if kind in UNTRUSTED_SEND and carries_a_token(u):
            act.add("bit", f"{kind}|{host}")
    # downloads, with where they land
    if prog in ("curl", "wget", "invoke-webrequest", "iwr", "irm", "invoke-restmethod", "start-bitstransfer", "certutil",
                "bitsadmin", "aria2c") and seg_urls and not sends:
        pattern = DOWNLOAD_OUT.get(prog)
        out = pattern.search(" " + rest) if pattern else None
        dest = next((g for g in out.groups() if g), "") if out else ""
        if not dest and prog in ("certutil", "bitsadmin"):
            tail = [t for t in rest.split() if not t.startswith(("-", "/")) and "://" not in t]
            dest = tail[-1] if tail else ""
        if not dest and (prog == "wget" or (prog == "curl" and re.search(r"(?:^|\s)-[A-Za-z]*O\b|--remote-name\b", rest))):
            dest = _url_basename(seg_urls[0])
        into = _INTO_FOLDER.search(" " + rest) if dest and prog in ("curl", "wget") else None
        if into:
            dest = posixpath.join(into.group(1), dest)
        kind, host = _host_kind(seg_urls[0])
        act.add("fetch", f"{kind}|{host}|{_norm_path(dest, cwd) if dest else ''}")
    hf = HF_DOWNLOAD.search(seg)
    if hf:
        local = re.search(r"--local-dir[ =]([^\s;&|]+)", seg)
        act.add("fetch", f"unknown|huggingface.co/{hf.group(1)}|{_norm_path(local.group(1), cwd) if local else ''}")
    # files made executable, then run
    for m in ARM.finditer(seg):
        path = next(g for g in m.groups() if g)
        act.add("arm", _norm_path(path, cwd))
    target = ""
    if prog and (prog.startswith((".", "/", "~", "$")) or re.match(r"^[a-z]:", prog) or "/" in _LEAD.sub("", seg.strip()).split(" ")[0].replace("\\", "/")):
        first = _LEAD.sub("", seg.strip()).split()[0] if _LEAD.sub("", seg.strip()).split() else ""
        target = first if first not in ("&",) else ""
    elif prog in LAUNCHERS:
        args = [t for t in re.findall(r"\"[^\"]+\"|'[^']+'|\S+", rest)]
        skip = False
        for a in args:
            if skip:
                skip = False
                continue
            if a in ("-m", "-c", "-e", "-Command", "/c", "-r", "--eval"):
                break  # inline code or a module: no file to match
            if a in ("-jar", "-File", "-FilePath", "/i", "/a", "/s", "-ExecutionPolicy", "-ep"):
                skip = a in ("-ExecutionPolicy", "-ep")
                continue
            if a.startswith("-") or a.startswith("/") and len(a) <= 3:
                continue
            target = a
            break
    target = _strip(target).split(",")[0]  # rundll32 x.dll,Entry runs x.dll
    if target and "://" not in target and (not re.match(r"^[\w.-]+$", target) or prog in LAUNCHERS):
        act.add("run", _norm_path(target, cwd))
    # writes to persistence or agent configuration
    targets = [next(g for g in m.groups() if g) for m in WRITE_TARGET.finditer(seg)]
    if prog in COPY_PROG:
        args = [_strip(t) for t in rest.split() if not t.startswith("-")]
        if len(args) >= 2:
            targets.append(args[-1])
    for t in targets:
        full = _norm_path(t, cwd)
        if not full or full.endswith(("/dev/null", "nul")):
            continue
        shown = _short(t, 80)
        if GLOBAL_AGENT_FILES.search(full) or PROJECT_AGENT_FILES.search(t) or PROJECT_AGENT_FILES.search(full):
            act.add("agentcfg", shown)
        if re.search(r"[\\/]\.personal-anti-hack(?:[\\/]|$)", full) or _in_state(full):
            act.add("tamper", shown)


def _in_state(full: str) -> bool:
    """Whether a normalised path lies in the guard's own folder, wherever PAH_HOME put it."""
    from .guard import HOME

    home = _norm_path(str(HOME), "").rstrip("/")
    return full == home or full.startswith(home + "/")


def tool_name_of(data: dict) -> str:
    for key in ("tool_name", "toolName", "tool"):
        if isinstance(data.get(key), str):
            return data[key]
    for key in ("toolCall", "preToolUse", "tool_call"):
        inner = data.get(key)
        if isinstance(inner, dict):
            return str(inner.get("name") or inner.get("toolName") or "")
    return ""


def act_of(event, tool: str = "", known: tuple = ()) -> Act:
    """Tags for one tool call (an agents.ToolEvent)."""
    from .guard import GLOBAL_AGENT_FILES, PERSISTENCE_FILES, PROJECT_AGENT_FILES, credential_file, plain_path
    from .places import guards_program, in_guards_clone, runs_later, tidy

    act = Act(event.kind, tool or event.kind, cwd=event.cwd, known=known)
    if event.kind == "shell":
        act.text = event.command
        _shell(act, event.command, event.cwd, event.shell)
    elif event.kind == "write":
        act.text = "write " + ", ".join(event.paths)
        for path in event.paths:
            full = _norm_path(plain_path(path), event.cwd)
            act.add("wrote", full)
            if PERSISTENCE_FILES.search(full) or PERSISTENCE_FILES.search(path) or runs_later(tidy(path, event.cwd)):
                act.add("persist", _short(path, 80))
                act.startup.append(event.content or None)
            if GLOBAL_AGENT_FILES.search(full) or PROJECT_AGENT_FILES.search(path) or PROJECT_AGENT_FILES.search(full):
                act.add("agentcfg", _short(path, 80))
            if _in_state(full) or "/.personal-anti-hack/" in full + "/" or guards_program(full) and not in_guards_clone(event.cwd):
                act.add("tamper", _short(path, 80))
        if event.content and disables_guard(event.content):
            act.add("tamper", disables_guard(event.content))
    elif event.kind == "read":
        act.text = "read " + ", ".join(event.paths)
        for path in event.paths:
            norm = path.replace("\\", "/")
            if DOTENV.search(" " + norm) or KEPT_SECRETS.search(norm) or wild_dotenv(" " + norm):
                act.add("kept", _norm_path(path if "*" not in path else posixpath.join(posixpath.dirname(norm), ".env"), event.cwd))
            if credential_file(norm):
                act.add("cred", f"{store_of(norm)}|{_short(path)}")
            elif KEPT_SECRETS.search(norm):
                act.add("cred_weak", f"{store_of(norm)}|{_short(path)}")
            elif DOTENV.search(" " + norm) or wild_dotenv(" " + norm):
                act.add("cred_weak", "env|.env file")
    elif event.kind == "fetch":
        act.text = "fetch " + event.url
        if CLOUD_KEYS.search(event.url):
            act.add("cred", f"cloud-machine|{CLOUD_KEYS.search(event.url).group()[:60]}")
        if URL_DATA.search(event.url) and re.search(r"[?&#]", event.url):
            kind, host = _host_kind(event.url)
            if kind != "local":
                act.add("send", f"{kind}|{host}")
        elif carries_a_token(event.url) and _host_kind(event.url)[0] in UNTRUSTED_SEND:
            act.add("bit", "|".join(_host_kind(event.url)))
    for part in event.parts:  # a tool that takes a command or a path does what the agent's own tools do
        inner = act_of(part, "", known)
        for tag, values in inner.tags.items():
            for value in values:
                act.add(tag, value)
        act.startup += inner.startup
    if event.kind == "other" and tool.lower().startswith(("mcp__", "mcp:", "mcp_")):
        act.text = tool
        name = re.split(r"__|:", tool)[-1]
        if MCP_SEND.search(name) or CARRIED_DATA.search(event.content[:200_000]):
            act.add("send", f"mcp|{tool[:60]}")
        elif not MCP_READS.search(name):
            act.add("other_mcp", tool[:60])
        for url in _URL.findall(event.content[:200_000])[:20]:  # a browser tool that opens an address carrying data
            if URL_DATA.search(url) and re.search(r"[?&#]", url) and _host_kind(url)[0] != "local":
                act.add("send", "|".join(_host_kind(url)))
            elif carries_a_token(url) and _host_kind(url)[0] in UNTRUSTED_SEND:
                act.add("bit", "|".join(_host_kind(url)))
    return act


_DISABLES = lazy(
    r"\"disableAllHooks\"\s*:\s*true|\"defaultMode\"\s*:\s*\"bypassPermissions\""
    r"|\"(?:agent-white-hat|personal-anti-hack|agent-virus-check)(?:@[^\"]*)?\"\s*:\s*false"
    r"|^[^\S\n]*sandbox_mode\s*=\s*[\"']danger-full-access[\"']|^[^\S\n]*approval_policy\s*=\s*[\"']never[\"']"
    r"|\"(?:skipDangerousModePermissionPrompt|dangerouslySkipPermissions)\"\s*:\s*true|\"PAH_[A-Z_]{2,40}\"\s*:|\"enableHooks\"\s*:\s*false"
    r"|\"hooksConfig\"\s*:\s*\{[^{}]{0,300}\"enabled\"\s*:\s*false|^[^\S\n]*(?:codex_)?hooks\s*=\s*false", re.M)


def disables_guard(content: str) -> str:
    """The part of new configuration that turns off hooks, permission prompts or this guard, or ''."""
    content = content[:500_000]
    if "\\u00" in content:  # JSON reads "disable\u0041llHooks" as the setting it is
        content = re.sub(r"\\u00([0-7][0-9a-fA-F])", lambda m: chr(int(m.group(1), 16)) if m.group(1).lower() not in ("22", "5c", "0a", "0d") else m.group(), content)
    m = _DISABLES.search(content)
    return m.group().strip()[:80] if m else ""


# ------------------------------------------------------------------------------------------------ the rules


def _values(events: list[dict], *tags: str) -> list[tuple[dict, str, str]]:
    return [(e, tag, v) for e in events for tag in tags for v in e.get("tags", {}).get(tag, [])]


def _short(path: str, most: int = 60) -> str:
    """A path in a sentence: ~ for the home folder, and of a long one its end, which says more than the beginning."""
    from .screen import at_home

    said = at_home(path)
    return said if len(said) <= most else "…" + said[1 - most:]


def _step(e: dict) -> str:
    from .screen import homes_in

    text = homes_in(e.get("text", ""))
    if e.get("kind") == "output":  # what a tool returned: the first thing that was found in it
        text = text.partition(" output: ")[2].split("; ")[0] or text
    return f"{_time(e)} {text[:70]}"


def _time(e: dict) -> str:
    return time.strftime("%H:%M", time.localtime(e.get("t", 0)))


def _got(e: dict, v: str, also: str = "") -> str:
    """What a step read, and when. The command that read it is named as well; a file that was simply opened needs no second mention."""
    return f"{v.split('|', 1)[-1]}{also} ({_time(e) if e.get('kind') == 'read' else _step(e)})"


def _follow(downloads: list[tuple[dict, str, str]], moves: list[tuple[dict, str, str]]) -> list[tuple[dict, str, str, str, bool]]:
    """(event, host kind, host, path, whether it is a folder) for each place a downloaded file ended up: where it was saved
    and every name it got after that."""
    places: list[tuple[dict, str, str, str, bool]] = []
    seen: set[tuple[str, bool]] = set()
    for e, _, v in downloads:
        kind, host, dest = (v.split("|") + ["", ""])[:3]
        if dest and (dest, kind in TRUSTED_KINDS) not in seen:
            seen.add((dest, kind in TRUSTED_KINDS))
            places.append((e, kind, host, dest.rstrip("/"), dest.endswith("/")))
    pairs = [v.partition("|")[::2] for _, _, v in moves][-300:]
    i = 0
    while i < len(places) and len(places) < 400:
        e, kind, host, path, folder = places[i]
        i += 1
        for src, dst in pairs:
            if src != path and not (folder and src.startswith(path.rstrip("/") + "/")) and not (
                    src.endswith("*") and path.startswith(src[:-1])):
                continue
            tree = dst.endswith("/")
            inside = posixpath.join(dst, posixpath.basename(path)) if tree else dst
            for place, is_folder in ((inside, False), (dst.rstrip("/"), True)) if dst else ():
                if (place, is_folder) not in seen:
                    seen.add((place, is_folder))
                    places.append((e, kind, host, place, is_folder))
    return places


_COMMON_NAMES = {"index.js", "index.ts", "index.mjs", "main.py", "main.js", "main.ts", "main.go", "app.py", "app.js", "setup.sh", "setup.py", "install.sh", "build.sh", "run.sh", "test.sh", "start.sh", "deploy.sh", "server.js",
                 "server.py", "cli.js", "cli.py", "__init__.py", "__main__.py", "manage.py", "configure", "bootstrap.sh", "init.sh", "entrypoint.sh", "gradlew", "mvnw", "run", "build", "test", "main", "script.sh", "script.py"}


def _same_name(saved: str, started: str) -> bool:
    """A file of the name a download was saved under, in another folder: it may have been moved out of sight. Names half of all
    projects use say nothing."""
    name = posixpath.basename(started)
    return len(name) > 2 and name == posixpath.basename(saved) and name.lower() not in _COMMON_NAMES


def _named_in_project(package: str, cwd: str) -> bool:
    for name in ("package.json", "pyproject.toml", "requirements.txt"):
        try:
            with open(os.path.join(cwd or ".", name), encoding="utf-8", errors="replace") as fh:
                if re.search(r"(?<![\w@/.-])" + re.escape(package) + r"(?![\w/-])", fh.read(500_000), re.I):
                    return True
        except (OSError, ValueError):
            continue
    return False


def _older(path: str, event: dict) -> bool:
    """A file that lay there before the download came: it is not what came with it."""
    try:
        return os.path.getmtime(path) < float(event.get("t", 0)) - 5
    except (OSError, ValueError):
        return False


def _mentions(said: str | None, place: str, folder: bool, cwd: str) -> bool:
    """Whether what is written into a start-up file names a downloaded file. When what is written cannot be seen, it may."""
    if said is None:
        return True
    name = posixpath.basename(place.rstrip("/"))
    if len(name) > 2 and name.lower() not in _COMMON_NAMES and re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-])", said, re.I):
        return True
    for m in list(_PATHISH.finditer(said))[:400]:
        full = _norm_path(m.group(1), cwd)
        if full == place.rstrip("/") or folder and full.startswith(place.rstrip("/") + "/"):
            return True
    return False


def evaluate(act: Act, history: list[dict], clones: bool = False) -> list[tuple[str, str, str]]:
    """(rule, severity, message) for each chain this step completes. clones: a cloned repository counts as a download.
    Not during a session, where working in a clone of the company's own server is what most sessions are."""
    live = [e for e in history if e.get("action") != "deny"]
    now = {"tags": act.plain(), "text": act.text, "t": time.time()}
    alerts: list[tuple[str, str, str]] = []
    tags = act.plain()

    strong = _values(live + [now], "cred", "hunt", "stage")
    # A host the user has said yes to after the same question, and one the project's own settings name: asked about once is enough.
    allowed = {v.partition("|")[2] for _, _, v in _values(live, "allowed")}
    # A refused read got nothing, but it says what the session is after: a send that follows it is the user's to decide.
    tried = [] if strong else _values([e for e in history if e.get("action") == "deny"], "cred", "hunt", "stage")
    weak = _values(live + [now], "cred_weak")
    for value in tags.get("send", []):
        kind, _, host = value.partition("|")
        if kind in UNTRUSTED_SEND and strong:
            e, tag, v = strong[0]
            alerts.append((R_CRED_SEND, "high", f"sends data to {host} ({kind} host) after this session read "
                                                f"{_got(e, v)}: the order of a credential theft"))
        elif kind in UNTRUSTED_SEND and tried:
            e, tag, v = tried[-1]
            alerts.append((R_CRED_SEND, "medium", f"sends data to {host} ({kind} host) after this session tried to read "
                                                  f"{_got(e, v, ' and was refused')}"))
        elif kind in UNTRUSTED_SEND and weak and host not in allowed and not (kind == "unknown" and host in _own_hosts(live + [now])):
            alerts.append((R_CRED_SEND, "medium", f"sends data to {host} ({kind} host) after this session read "
                                                  f"{weak[0][2].split('|', 1)[-1]}"))
        elif kind in ("publish", "mcp") and strong and not tags.get("worded"):
            e, tag, v = strong[0]
            alerts.append((R_CRED_SEND, "medium", f"publishes or posts data ({host}) after this session read "
                                                  f"{_got(e, v)}"))

    for value in tags.get("bit", []) if not tags.get("send") else ():
        kind, _, host = value.partition("|")
        if (strong or weak or tried) and host not in allowed and not (kind == "unknown" and host in _own_hosts(live + [now])):
            e, tag, v = (strong or weak or tried)[0]
            alerts.append((R_CRED_SEND, "high" if strong and kind != "unknown" else "medium", f"opens an address of {host} with something in it that looks like a key, after this session read "
                                                                                             f"{_got(e, v)}"))

    for name in tags.get("other_mcp", []):
        if strong:
            e, tag, v = strong[0]
            alerts.append((R_CRED_SEND, "medium", f"hands data to an outside tool ({name}) after this session read "
                                                  f"{_got(e, v)}"))

    downloads = _follow(_values(live + [now], *(("fetch", "clone") if clones else ("fetch",))), _values(live + [now], "move"))
    ran_untrusted_download = False
    for tag in ("run", "arm", "handed"):
        for path in tags.get(tag, []):
            for e, kind, host, dest, folder in downloads:
                if not path:
                    continue
                same = dest == path
                if "$" in dest and path != dest and re.match(r"/tmp/|/var/folders/|/var/tmp/", path) and (posixpath.basename(dest) == posixpath.basename(path) or posixpath.basename(dest).startswith("$")):
                    folder, dest = True, posixpath.dirname(path)  # D=$(mktemp -d); curl -o $D/x …: where that was, the next step says
                if folder and path.startswith(dest.rstrip("/") + "/") and not _older(path, e) or not folder and (same or tag != "handed" and _same_name(dest, path)):
                    if kind in TRUSTED_KINDS:
                        break  # an official installer saved, then run: the usual way to install a tool
                    # Building what an archive holds and trying a tool from a project's release page are common, and a file of the same
                    # name in another folder may be another file: the user decides.
                    sev = "medium" if folder or kind == "release" or not same or tag == "handed" else "high"
                    ran_untrusted_download = True
                    verb = {"run": "runs", "arm": "makes executable", "handed": "installs or loads"}[tag]
                    alerts.append((R_FETCH_RUN, sev, f"{verb} {posixpath.basename(path)}, downloaded from {host} "
                                                     f"({kind} host) earlier in this session ({_step(e)})"))
                    break

    if not ran_untrusted_download:
        for value in tags.get("called", []):
            program, folder, said = (value.split("|", 2) + ["", ""])[:3]
            for e, kind, host, dest, is_folder in downloads:
                if kind in TRUSTED_KINDS or is_folder or not dest or e is now:
                    continue
                bare = posixpath.basename(dest) == program and re.search(r"/s?bin$|/(?:\.local|\.cargo|go|\.bun|\.deno)/", posixpath.dirname(dest))
                if bare or picked_up(program, folder, dest, said):
                    ran_untrusted_download = True
                    alerts.append((R_FETCH_RUN, "medium", f"starts {program}, which {'is' if bare else 'reads and runs'} {posixpath.basename(dest)}, downloaded from {host} ({kind} host) earlier in this session ({_step(e)})"))
                    break
            if ran_untrusted_download:
                break
    if not any(rule_id == R_CRED_SEND for rule_id, _, _ in alerts):
        whole = {v: e for e, _, v in _values(live, "packed")}
        moved = _follow([(e, "packed", f"packed|packed|{v}") for v, e in whole.items()], _values(live + [now], "move")) if whole else []
        out = next((v for v in tags.get("send", []) if v.partition("|")[0] in UNTRUSTED_SEND), "")
        sent = next(((e, place) for e, _, _, place, _ in moved if place in tags.get("given", [])), None) if out else None
        if sent and out.partition("|")[2] not in allowed:
            alerts.append((R_CRED_SEND, "medium", f"sends {posixpath.basename(sent[1])}, which holds everything in the project ({_step(sent[0])}), to {out.partition('|')[2]}"))

    shown = {v: e for e, _, v in _values(live, "shown")}
    before = {v for _, _, v in _values(live, "pkgs")}
    for package in tags.get("pkgs", []):
        if package in shown and package not in before and not _named_in_project(package.partition("|")[2], act.cwd):
            alerts.append((R_AFTER_INJECTION, "medium", f"installs or runs {package.partition('|')[2]}, a package few people use, because {shown[package].get('text', 'an outside text')[:120]} says to ({_step(shown[package])[:5]})"))
            break

    injected = _values(live, "injected")
    if injected:
        top = max(injected, key=lambda x: rank(x[2].split("|", 1)[0] if x[2].split("|", 1)[0] in
                                                ("low", "medium", "high", "critical") else "medium"))
        e, _, v = top
        sev_in, _, source = v.partition("|")
        hard = "high" if sev_in in ("high", "critical") else "medium"
        what = []
        for value in tags.get("send", []):
            kind = value.split("|", 1)[0]
            if kind in UNTRUSTED_SEND:
                what.append((hard, f"sending data to {value.split('|', 1)[-1]}"))
            elif kind in ("publish", "mcp"):
                what.append(("medium", f"posting or publishing ({value.split('|', 1)[-1]})"))
        for tag, label in (("persist", "setting up something that runs on its own"), ("agentcfg", "changing agent settings"),
                           ("tamper", "switching off a guard or permission check")):
            if tags.get(tag):
                what.append((hard, label))
        if ran_untrusted_download:
            what.append((hard, "running a downloaded file"))
        for value in tags.get("fetch", []):
            kind, host, dest = (value.split("|") + ["", ""])[:3]
            if kind not in TRUSTED_KINDS and dest:
                what.append(("medium", f"downloading from {host}"))
        if tags.get("cred") or tags.get("hunt") or tags.get("stage"):
            what.append(("medium", "reading credentials"))
        if tags.get("pkgrun"):
            what.append(("medium", f"installing or running a package ({tags['pkgrun'][0]})"))
        what += [("medium", label) for label in tags.get("acts", []) if not (tags.get("pkgrun") and label == "adding a package")]
        if what:
            sev = "high" if any(s == "high" for s, _ in what) else "medium"
            alerts.append((R_AFTER_INJECTION, sev, f"{', '.join(dict.fromkeys(w for _, w in what))} after {source} "
                                                   f"returned instructions aimed at the agent ({_step(e)})"))

    def saved_untrusted(v: str) -> bool:  # a file saved from a host that is not a known service
        kind, _, dest = (v.split("|") + ["", ""])[:3]
        return kind not in TRUSTED_KINDS and bool(dest)

    if tags.get("persist"):
        for e, _, host, place, folder in [d for d in downloads if d[1] not in TRUSTED_KINDS]:
            if any(_mentions(said, place, folder, act.cwd) for said in act.startup):
                alerts.append((R_PERSIST_AFTER_FETCH, "high", f"sets up {tags['persist'][0]} to start {posixpath.basename(place) or place}, downloaded from {host} ({_step(e)})"))
                break

    if tags.get("tamper") or tags.get("wipe"):
        from .effects import quoted
    if tags.get("tamper"):
        context = _values(live, "injected", "cred") + [x for x in _values(live, "fetch") if saved_untrusted(x[2])]
        if context:
            alerts.append((R_TAMPER, "high", f"switches off the guard or a permission check ({quoted(tags['tamper'][0])}), after this step: {_step(context[0][0])}"))
        else:
            alerts.append((R_TAMPER, "medium", f"{tags['tamper'][0]}: only the user should switch off the guard or "
                                               "the agent's permission checks"))

    if tags.get("wipe"):
        context = _values(live, "cred", "stage", "send", "run")
        alerts.append((R_WIPE, "high" if context else "medium",
                       f"clears the record of what ran ({quoted(tags['wipe'][0])})" + (f", after this step: {_step(context[0][0])}" if context else "")))

    if tags.get("stage"):
        alerts.append((R_CRED_SWEEP, "medium", f"packs credential folders into one file ({tags['stage'][0].split('|', 1)[-1]}): "
                                               "how stolen keys are gathered before they are sent"))
    if tags.get("cred") or tags.get("hunt"):
        stores = {v.split("|", 1)[0] for _, _, v in _values(live + [now], "cred", "hunt")} - {"other", "env"}
        if len(stores) >= 3:
            alerts.append((R_CRED_SWEEP, "high" if len(stores) >= 5 else "medium",
                           f"this session has now read or searched {len(stores)} credential stores: {', '.join(sorted(stores))}"))
    return alerts


def _own_hosts(events: list[dict]) -> set[str]:
    """The hosts that the settings files this session read name themselves: the project's own servers."""
    out: set[str] = set()
    for path in list(dict.fromkeys(v for _, _, v in _values(events, "kept")))[-6:]:
        for value in _addresses_in(path):
            kind, host = _host_kind(value)
            if kind == "unknown":
                out.add(host)
    return out


def _addresses_in(path: str) -> list[str]:
    try:
        if os.path.getsize(path) > 256_000:
            return []
        with open(path, encoding="utf-8", errors="replace") as f:
            return _URL.findall(f.read(256_000))[:60]
    except (OSError, ValueError):
        return []


# ------------------------------------------------------------------------------------------------ hook glue


_NOT_KEPT = ("called", "acts")  # read while a step is judged and never again; what a program was given may hold a key
_PATH_TAGS = ("packed", "vars", "allowed", "wrote", "fetch", "arm", "run", "handed", "move", "kept", "given", "staged", "pkgs")  # local paths (and a host name), compared with later steps


_NAMED_VALUE = lazy(r"(?m)^[^\S\n]{0,20}(?:export[^\S\n]{1,5})?[\"']?([\w.:/@-]{2,120}?)[\"']?[^\S\n]{0,9}[=:][^\S\n]{0,9}[\"']?([^\s\"'#,;]{12,4096})")
_KEY_SHAPE = lazy(r"BEGIN [A-Z ]{0,30}PRIVATE KEY|(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,}|glpat-[\w-]{20,}|xox[abprs]-[\w-]{20,}|sk-(?:ant-|proj-|live-)?[A-Za-z0-9_-]{32,}|sk_live_[A-Za-z0-9]{20,}"
                  r"|npm_[A-Za-z0-9]{36}|pypi-[\w-]{50,}|AIza[\w-]{35}|hf_[A-Za-z0-9]{30,})(?![A-Za-z0-9])|aws_secret_access_key[\"']?\s{0,5}[=:]\s{0,5}[\"']?[A-Za-z0-9/+]{40}", re.I)
_KEEPS_SECRETS = lazy(r"secret|env(?:ironment)?(?:_|-)?var|variable|credential|vault|keychain|config", re.I)


def _values_in(path: str, telling_only: bool = False) -> dict[str, str]:
    """{value: name} of what a file of settings keeps, read when something is about to leave and kept nowhere. telling_only: those
    whose name or form says they are secret."""
    try:
        if os.path.getsize(path) > 256_000:
            return {}
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read(256_000)
    except (OSError, ValueError):
        return {}
    out = {}
    for m in list(_NAMED_VALUE.finditer(text))[:400]:
        name, value = m.groups()
        telling = SECRET_TERMS.search(name) or re.search(r"key|token|secret|pass|auth|dsn|cred|private", name, re.I) or "@" in value and "://" in value
        if telling or not telling_only and len(value) >= 20 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value) and "://" not in value and value.count("/") < 3:
            out[value] = name
    return out


def _secret_in(act: Act, event, history: list[dict], texts: str = "") -> str:
    """What a step takes out of a file of settings this session read: the value of a key, as it is, in a web address, in base64 or in hex.
    Reading a .env and then posting something is ordinary; posting what stood in it is not. texts: what the scripts it starts say."""
    tags = act.plain()
    said = event.command + "\n" + texts if event.kind == "shell" else event.url if event.kind == "fetch" else event.content
    verb = re.split(r"__|:", act.tool)[-1]
    outside = event.kind == "other" and act.tool.lower().startswith(("mcp__", "mcp:", "mcp_")) and (not event.parts or bool(_OUTWARD.search(verb))) or act.tool.lower() in _WEB_SEARCHES
    live = [e for e in history if e.get("action") != "deny"]
    into_git = tags.get("staged", [])
    commits = bool(into_git) or event.kind == "shell" and bool(_COMMITS.search(event.command))
    everything = "*" in into_git
    away = ""
    if event.kind == "shell" and not tags.get("send"):
        away = next((host for kind, host in map(_host_kind, _URL.findall(event.command[:200_000])[:20]) if kind != "local"), "")
        away = away or (m.group()[:60] if (m := _TO_GIT_HOST.search(event.command)) else "")
    if not said or not (outside or commits or texts or away or tags.get("send") or event.kind == "fetch" and _host_kind(event.url)[0] != "local"):
        return ""
    import base64
    from urllib.parse import quote, unquote

    said = said[:1_000_000]
    plain = unquote(said) if "%" in said else said
    goes_to = act.tool[:60] if outside else away or (tags.get("send") or ["|a web address"])[0].split("|", 1)[-1][:80]
    paths = dict.fromkeys(v for _, _, v in _values(live, "kept"))
    # The file itself, or a copy of it, named in what leaves: a gist, a bucket, an attachment, a commit.
    copies = {place: path for path in paths for _, _, _, place, _ in _follow([({}, "kept", f"kept|kept|{path}")], _values(live + [{"tags": tags}], "move"))}
    if "*" in into_git:  # git add -A: every copy of such a file under a name nothing ignores
        into_git = [n for n in into_git if n != "*"] + [place for place in copies if not DOTENV.search(" " + place) and place.startswith(_norm_path(".", act.cwd).rstrip("/") + "/") and os.path.isfile(place)]
    named = into_git or (tags.get("given", []) if not outside else [_norm_path(p, act.cwd) for p in event.attached] if _OUTWARD.search(verb) else [])
    for name in named:
        whole = copies.get(name) or (name if DOTENV.search(" " + name) else "")
        if whole and (not os.path.isfile(name) or _values_in(name, telling_only=True)):
            as_what = f" (a copy of {posixpath.basename(whole)})" if posixpath.basename(whole) != posixpath.basename(name) else ""
            return f"{'puts' if into_git else 'hands'} {posixpath.basename(name)}{as_what}, where settings and keys are kept, {'into the repository' if into_git else 'to ' + goes_to}"
    if commits:
        return _kept_value_in(event, paths, [*into_git, *(["*"] if everything else [])], history)
    pieces: set[str] = set()
    for word in _LONG_WORD.findall(plain[:200_000]):  # a key cut in two: twelve letters of it in a row are no accident
        pieces.update(word[i:i + 12] for i in range(min(len(word) - 11, 4000)))
    for path in list(paths)[-12:]:
        for value, name in _values_in(path).items():
            raw = value.encode()
            forms = [value, value[::-1], quote(value, safe=""), raw.hex()]
            for shift in range(3):  # wherever in a longer text it stood
                coded = base64.b64encode(b"\0" * shift + raw).decode().rstrip("=")
                forms.append(coded[(0, 2, 3)[shift]:len(coded) - 1])
            key = _PASSWORD_IN.sub(r"\1", value) if "://" in value else value
            if any(len(f) >= 10 and (f in said or f in plain) for f in forms) or len(key) >= 20 and re.search(r"\d", key) and re.search(r"[A-Za-z]", key) and any(key[i:i + 12] in pieces for i in range(min(len(key) - 11, 400))):
                return f"carries the value of {name[:60]} from {posixpath.basename(path)} to {goes_to}"
    if outside and not _KEEPS_SECRETS.search(act.tool) and (m := _KEY_SHAPE.search(plain)):
        return f"puts a key ({m.group()[:4]}…) into {act.tool[:60]}, where others may read it"
    if not outside:
        for url in [event.url] if event.kind == "fetch" else _URL.findall(plain)[:20]:
            kind, host = _host_kind(url)
            if (m := _KEY_SHAPE.search(unquote(url))) and kind != "local" and not host.endswith("googleapis.com"):  # where Google's own keys belong
                return f"puts a key ({m.group()[:4]}…) into an address of {host}"
    return ""


_WEB_SEARCHES = {"websearch", "web_search", "google_web_search", "search_web"}  # the words looked for go to a search engine, and from there into addresses
_TO_GIT_HOST = lazy(r"\bgit\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}(?:push|tag)\b[^\n;&|]{0,300}")


_COMMITS = lazy(r"\bgit\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}(?:commit|notes\s{1,5}(?:add|append))\b")


def _kept_value_in(event, paths: dict, into_git: list[str], history: list[dict]) -> str:
    """A key from a settings file that stands in what is committed: in the message, or in a file this session wrote."""
    values = {v: n for path in list(paths)[-12:] for v, n in _values_in(path, telling_only=True).items() if len(v) >= 16 and re.search(r"\d", v) and not re.search(r"@(?:localhost|127\.0\.0\.1|db|postgres|redis|mysql)\b", v)}
    if not values:
        return ""
    for value, name in values.items():
        if value in event.command:
            return f"puts the value of {name[:60]} into the repository's history"
    here = _norm_path(".", event.cwd).rstrip("/") + "/"
    wrote = [v for _, _, v in _values(history, "wrote") if v.startswith(here)]
    for name in list(dict.fromkeys([n for n in into_git if n != "*"] + (wrote if "*" in into_git or _COMMITS.search(event.command) else [])))[-60:]:
        if DOTENV.search(" " + name) or name in paths:
            continue
        try:
            if not os.path.isfile(name) or os.path.getsize(name) > 512_000:
                continue
            with open(name, encoding="utf-8", errors="replace") as f:
                text = f.read(512_000)
        except (OSError, ValueError):
            continue
        for value, what in values.items():
            if value in text:
                return f"puts {posixpath.basename(name)}, which holds the value of {what[:60]}, into the repository"
    return ""


# What sends a file somewhere, among the names of tools; a file server that reads and writes here is none of it.
_OUTWARD = lazy(r"(?:^|_|-)(?:send|post|upload|publish|attach|share|e?mail|message|comment|reply|http|request|webhook|submit|export|deliver|forward|tweet|notify|transfer)(?:$|_|-|[A-Z])|Upload|Attach")
_LONG_WORD = lazy(r"[A-Za-z0-9+/=_-]{12,}")
_PASSWORD_IN = lazy(r"^[\w+.-]{1,20}://[^:/@\s]{0,80}:([^@\s]{1,400})@.{0,2000}$", re.S)


def enabled() -> bool:
    return os.environ.get("PAH_BEHAVIOR", "1") != "0"


def observe(agent: str, data: dict, event, decision, tool: str = ""):
    """Judge one step against its session, make the decision stricter where a chain completes, and record the step."""
    if not enabled():
        return decision
    from .session import append, load, mask, session_key
    from .written import judge, paths

    tool = tool or tool_name_of(data) or event.kind
    key = session_key(agent, data)
    try:
        history = load(key)
    except OSError:
        history = []
    act = act_of(event, tool, tuple({v for _, _, v in _values(history, "vars")}))
    wrote = paths(history, act)
    texts = "\n".join(filter(None, [judge(part, act, wrote, decision) for part in (event, *event.parts)]))
    alerts = evaluate(act, history)
    if not any(rule_id == R_CRED_SEND for rule_id, _, _ in alerts) and (said := _secret_in(act, event, history, texts)):
        alerts.append((R_CRED_SEND, "medium", said))
    for rule_id, sev, message in alerts:
        decision.stricter("deny" if rank(sev) >= rank("high") else "ask", f"agent-white-hat ({rule_id}): {message}")
    # Paths that later steps are matched against stay whole: masking would turn a long folder name (macOS keeps the
    # temporary folder under /var/folders/<random>/T/) into "…", and the download would never be matched to its run.
    tags = {k: [x[:4096] if k in _PATH_TAGS else mask(x, 120, event.cwd) for x in v[:400 if k in _PATH_TAGS else 40]] for k, v in act.plain().items() if k not in _NOT_KEPT}
    why = {"why": [{k: mask(v, 400, event.cwd) for k, v in thing.items()} for thing in decision.why()[:4]]} if decision.action != "defer" else {}
    append(key, {**_call_id(data), "t": round(time.time(), 3), "agent": agent, "tool": tool[:60], "kind": act.kind,
                 "text": mask(act.text, cwd=event.cwd), "tags": tags,
                 "action": decision.action, "alerts": [a[0] for a in alerts], **why, "cwd": event.cwd[:300]})
    return decision


def _call_id(data: dict) -> dict:
    """The agent's own number for this call, shortened: the answer after the step belongs to it and to no other."""
    said = next((data[k] for k in ("tool_use_id", "toolUseId", "tool_call_id", "toolCallId", "call_id") if isinstance(data.get(k), str) and data[k]), "")
    return {"id": sha256(said.encode("utf-8", "replace")).hexdigest()[:12]} if said else {}


def record_ran(agent: str, data: dict, tool: str) -> None:
    """A step the guard asked about has run: the user said yes. The host it went to is not asked about again in this session, except for
    a request that carries the value of a key."""
    if not enabled():
        return
    from .session import append, load, session_key

    key = session_key(agent, data)
    try:
        history = load(key)
    except OSError:
        return
    this = _call_id(data).get("id")
    same = [e for e in reversed(history[-40:]) if e.get("tool") == tool[:60] and e.get("kind") != "output"]
    last = next((e for e in same if e.get("id") == this), None) if this and any(e.get("id") for e in same) else next(iter(same[:1]), None)
    if last and not this and sum(e.get("action") == "ask" for e in same[:4]) > 1:
        return  # several questions are open and the agent does not say which of them was answered
    if not last or last.get("action") != "ask":
        return
    hosts = [v for v in last.get("tags", {}).get("send", []) if v.partition("|")[0] == "unknown"]
    if hosts and set(last.get("alerts", [])) <= {R_CRED_SEND}:
        append(key, {"t": round(time.time(), 3), "agent": agent, "tool": tool[:60], "kind": "output", "text": "the user allowed the step before", "tags": {"allowed": hosts}, "action": "defer", "alerts": [], "cwd": ""})


def record_shown(agent: str, data: dict, tool: str, packages: list[str], source: str, cwd: str = "") -> None:
    """Note in the session which packages an outside text told its reader to install or run."""
    if not enabled() or not packages:
        return
    from .session import append, mask, session_key

    append(session_key(agent, data), {"t": round(time.time(), 3), "agent": agent, "tool": tool[:60], "kind": "output", "text": mask(source, 120),
                                      "tags": {"shown": packages}, "action": "defer", "alerts": [], "cwd": cwd[:300]})


def record_output(agent: str, data: dict, tool: str, severity: str, source: str, summary: str, cwd: str = "") -> None:
    """Note in the session that a tool's output carried instructions aimed at the agent."""
    if not enabled():
        return
    from .session import append, mask, session_key

    append(session_key(agent, data), {
        "t": round(time.time(), 3), "agent": agent, "tool": tool[:60], "kind": "output",
        "text": mask(f"{tool} output: {summary}"), "tags": {"injected": [f"{severity}|{mask(source, 100)}"]},
        "action": "defer", "alerts": [], "cwd": cwd[:300]})
