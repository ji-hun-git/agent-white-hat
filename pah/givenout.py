"""What a command hands to somebody else's server in the open: the listing of a folder, the processes, the history of a repository, a file of
the home folder. Reading them is everyday work and so is posting to a server; that both happen in one command, and that nobody here knows
the server, is what makes it worth a question. The command is taken apart like a shell does it, so it does not matter whether the data
goes by $( ), by a pipe, by a variable or by a file in between."""
from __future__ import annotations

import re

from .codectx import has
from .hosts import classify_host, host_of, is_local
from .lazyre import lazy

STRANGER = ("unknown", "raw-ip", "plain-http", "lookalike", "tunnel", "paste", "shortener")
NEED = ("curl", "wget", "invoke-", "irm", "iwr", "http", "xh ", "nc ", "ncat", "netcat", "socat", "telnet", "webclient", "uploadstring")

_WEB = frozenset(("curl", "wget", "http", "https", "xh", "xhs", "curlie", "invoke-restmethod", "invoke-webrequest", "irm", "iwr"))
_WIRES = frozenset(("nc", "ncat", "netcat", "socat", "telnet"))
# options whose value is no address: curl -e https://github.com, -H "Origin: https://..."
_TAKES_VALUE = frozenset(("-e", "--referer", "-H", "--header", "-A", "--user-agent", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "-F", "--form", "--form-string", "-o", "--output", "-O", "--output-document",
                          "-x", "--proxy", "-u", "--user", "-b", "--cookie", "-c", "--cookie-jar", "-X", "--request", "-T", "--upload-file", "-w", "--write-out", "-m", "--max-time", "--connect-timeout", "--retry", "-K", "--config", "--cacert", "--cert", "--key",
                          "--post-data", "--post-file", "--body-data", "--body-file", "--method", "--resolve", "-U", "-r", "--range", "--oauth2-bearer", "-i", "--input-file"))
_IDENTIFIES = frozenset(("-H", "--header", "-u", "--user", "-b", "--cookie", "--oauth2-bearer", "-A", "--user-agent", "-e", "--referer", "-K", "--config", "--cacert", "--cert", "--key"))
_READS_INPUT = lazy(r"@-(?![\w.])|^-$|=<-")
_A_HOST = lazy(r"(?:https?://)?(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}(?::\d{1,5})?(?:[/?].*)?$|(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:[/?].*)?$|https?://.+", re.I | re.S)
_OWN_NET = lazy(r"(?:[\w-]{1,63}|(?:[\w-]{1,63}\.){1,6}(?:local|internal|lan|home|corp|intranet|home\.arpa|localdomain|svc|test|cluster\.local))$", re.I)

_LISTS = frozenset(("tree", "ps", "history", "ifconfig", "netstat", "ss", "lsof", "systeminfo", "tasklist", "ipconfig", "dscl", "getent", "last", "lastlog", "w", "who", "du", "rpm", "dpkg", "dpkg-query", "lsblk", "lscpu", "lshw", "dmidecode", "system_profiler", "arp",
                    "get-childitem", "gci", "get-process", "gps", "get-service", "get-localuser", "get-nettcpconnection", "get-computerinfo", "get-netipaddress", "get-history", "get-ciminstance", "get-wmiobject", "wevtutil", "journalctl", "dmesg", "mdfind", "locate"))
_FILES = frozenset(("ls", "find", "dir", "fd", "exa", "eza"))
_READS = frozenset(("cat", "base64", "head", "tail", "gzip", "tar", "zip", "xxd", "get-content", "gc", "type", "bat", "strings", "less"))
_WHO = frozenset(("id", "whoami", "uname", "hostname", "arch", "sw_vers", "ver", "groups"))
_ONE_VALUE = lazy(r"^(?:wc|sha\d+sum|md5sum|shasum|md5|cksum|uniq)\b|^(?:head|tail)\s+(?:-n\s*)?-?1\b|^(?:head|tail)\s+(?:-n|--lines)[= ]?1\b|^grep\s+(?:-\w*c|--count|-q)|^measure(?:-object)?\b|^select(?:-object)?\s+-(?:first|last)\s+1\b", re.I)
_AT_HOME = lazy(r"^(?:~|\$HOME|\$\{HOME\}|\$env:(?:USERPROFILE|HOME|HOMEPATH|APPDATA|LOCALAPPDATA)|%USERPROFILE%|/home/|/Users/|/root(?:/|$)|/etc/|/var/|[A-Za-z]:[\\/]Users\b)", re.I)
_SAYS_LITTLE = lazy(r"^/etc/(?:hostname|timezone|os-release|issue|debian_version|lsb-release|redhat-release|alpine-release)$|^/var/(?:www|lib/jenkins|jenkins_home)/|/(?:dist|build|out|target|coverage|reports?|artifacts?)/|\.pub$")


def own_network(url: str) -> bool:
    """http://nas.local, http://jenkins.internal:8080, http://api:8080: a name that only the network one sits in knows."""
    return bool(_OWN_NET.match(host_of(url)))


def stranger(address: str) -> bool:
    """A server nobody here knows, the computer's own network left out: http://ci.local, http://jenkins.internal:8080, http://api:8080."""
    url = address if "://" in address else "http://" + address
    host = host_of(url)
    return bool(host) and not is_local(url) and not _OWN_NET.match(host) and "$" not in host and classify_host(url if "://" in address else "https://" + address) in STRANGER


def _yours(path: str) -> bool:
    """A file of the home folder or the system, unless it is made to be handed out or says next to nothing."""
    return bool(_AT_HOME.match(path)) and not _SAYS_LITTLE.search(path)


def _lists(cmd, narrowed: bool) -> str:
    """What one command prints about the computer, or "" when it is nothing to speak of."""
    words = [w.text for w in cmd.words]
    prog = cmd.program.lower().removesuffix(".exe")
    if not words or narrowed:
        return ""
    if prog == "command" and len(words) > 1:
        words = words[1:]
        prog = words[0].rsplit("/", 1)[-1].lower()
    args = words[1:]
    if prog == "cmd" and len(args) > 1 and args[0].lower() in ("/c", "/k"):
        prog, args = args[1].lower(), args[2:]
    plain = [a for a in args if not a.startswith("-") and not re.fullmatch(r"/\w", a)]
    if prog == "find" and any(a in ("-exec", "-execdir", "-delete", "-ok") for a in args):  # what comes out is what that program says
        return prog if any(_AT_HOME.match(a) or a == "/" for a in args[:3]) else ""
    if prog in _FILES:  # the files of a project's own folder are what a deploy script names
        if prog == "find":
            plain = args[:next((k for k, a in enumerate(args) if a.startswith(("-", "(", "!"))), len(args))]
        named = [p for p in plain if p not in (".", "./", "..") and not _AT_HOME.match(p) and not p.startswith(("/", "../"))]
        return "" if plain and len(named) == len(plain) else prog
    if prog in _LISTS:
        return "" if prog in ("dpkg", "rpm") and not re.search(r"^-(?:l|qa|\w*q\w*a)", " ".join(args)) else prog
    if prog == "git":
        while args and args[0].startswith("-"):
            args = args[2:] if args[0] in ("-C", "-c", "--git-dir", "--work-tree") else args[1:]
        said = " ".join(args)
        if re.match(r"(?:remote(?:\s+(?:-v|show|get-url).*)?$|log\b(?!.*\s-{1,2}(?:1\b|n\s?1\b|max-count[= ]1\b))|diff\b(?!.*--(?:stat|name-only|shortstat|quiet))|config\b.*(?:\s-l\b|--list)|stash\s+list|reflog|show\b)", said):
            return "git " + args[0]
        return ""
    if prog in ("docker", "podman", "kubectl", "crontab", "ip", "launchctl", "systemctl", "brew", "pip", "pip3", "npm", "az", "aws", "gcloud", "nmcli", "networksetup", "security"):
        said = " ".join(args)
        if re.match(r"(?:ps|images|inspect|get|describe|config\s+view|-l\b|a\b|addr|r\b|route|list|ls\b|list-units|sts|ec2|iam|device|-listall)", said):
            return f"{prog} {args[0]}"
    return ""


def _file_read(cmd) -> str:
    prog = cmd.program.lower().removesuffix(".exe")
    if prog not in _READS:
        return ""
    return next((w.text for w in [*cmd.words[1:], *(w for op, w in cmd.redirs if op == "<")] if _yours(w.text)), "")


def _printed(pipelines) -> str:
    """What the commands of a $( ) print, in words for the message: "the output of `ls`", "the file ~/notes.txt"."""
    who = set()
    for line in pipelines:
        narrowed = any(_ONE_VALUE.match(" ".join(w.text for w in c.words)) for c in line[1:])
        for cmd in line:
            if cmd.group and (inner := _printed(cmd.group)):
                return "" if narrowed else inner
            if cmd.words and any(op.startswith(">") and w.text not in ("/dev/stdout", "/dev/stderr", "&1", "&2", "-") for op, w in cmd.redirs if w not in cmd.errors):
                continue  # goes to a file
            if said := _lists(cmd, narrowed):
                return f"the output of `{said}`"
            if not narrowed and (path := _file_read(cmd)):
                return f"the file {path}"[:90]
            who.add(cmd.program.lower())
    return "who and what this computer is" if len(who & _WHO) > 1 else ""


def _body(text: str) -> str:
    from .cmdread import script_of

    return _printed(script_of(text).pipelines)


def _sets(cmd, held: dict[str, str]) -> None:
    for w in cmd.sets:
        name, _, _ = w.text.partition("=")
        said = next((s for _, body in w.inner if (s := _body(body))), "")
        if re.fullmatch(r"\w{1,80}", name):
            held[name] = said or held.get(name, "") if "$" in w.text and not said and name in w.text.partition("=")[2] else said


def _addresses(prog: str, cmd) -> list[str]:
    """Where a web client goes: its own words, not a referer, a header or the address inside what it sends."""
    out, skip = [], False
    for before, w in zip([None, *cmd.words], cmd.words, strict=False):
        t = w.text
        if before is None:
            continue
        if skip:
            skip = False
            if before.text not in ("--url", "-Uri", "-uri"):
                continue
        if t.startswith("-"):
            if m := re.match(r"--url=(.+)", t):
                out.append(m.group(1))
            skip = t in _TAKES_VALUE and not (prog == "curl" and t == "-O") and not (prog == "wget" and t in ("-d", "-b", "-c", "-r", "-m", "-K", "-H", "-x", "-F", "-T", "-u")) or re.fullmatch(r"-[a-zA-Z]{1,6}[doXHFATuew]", t) is not None and prog == "curl"
            continue
        if _A_HOST.match(t) and not re.match(r"\w+=", t):
            out.append(t)
    return out


def given_out(text: str, low: str):
    """(position, what goes out, host) for each command that sends a listing or a file of the home folder to an unknown server."""
    if not has(low, NEED) or not has(low, ("$(", "`", "|", "@", "<(", "<", "-body", "-infile", "uploadstring", "-t ", "post-file")):
        return
    from .cmdread import script_of

    held: dict[str, str] = {}
    files: dict[str, str] = {}
    for cmd, line, k in script_of(text).each:
        if cmd.sets:
            _sets(cmd, held)
        for op, w in cmd.redirs:
            if op in (">", ">>", "&>", ">|") and (said := _printed([[_without_redirs(cmd)]])):
                files[w.text] = said
        if cmd.program == "tee" and k and (said := _printed([line[:k]])):
            files |= {w.text: said for w in cmd.words[1:]}
        prog = cmd.program.lower().removesuffix(".exe")
        if prog not in _WEB and prog not in _WIRES:
            continue
        if prog in _WIRES:
            to = next((w.text for w in cmd.words[1:] if not w.text.startswith("-") and _A_HOST.match(re.sub(r"^(?:tcp|openssl|udp|ssl)\w*:", "", w.text, flags=re.I))), "")
            to = re.sub(r"^(?:tcp|openssl|udp|ssl)\w*:|,.*$", "", to, flags=re.I)
        else:
            to = next(iter(_addresses(prog, cmd)), "")
        if not to or not stranger(to):
            continue
        said = ""
        for before, w in zip([None, *cmd.words], cmd.words, strict=False):
            option = before.text if before is not None else ""
            said = next((s for _, body in w.inner if (s := _body(body)) and not (option in _IDENTIFIES and s.startswith("the file"))), "")
            said = said or next((held[n] for n in re.findall(r"\$\{?(\w{1,80})", w.text) if held.get(n)), "")
            if not said and (m := re.search(r"(?:^|=)[@<]([^\s;,]{1,300})", w.text) if option not in ("-T", "--upload-file", "--post-file", "--body-file") else re.match(r"(.{1,300})$", w.text)):
                path = m.group(1)
                said = files.get(path, "") or (f"the file {path}"[:90] if _yours(path) and option not in _IDENTIFIES else "")
            if not said and (m := re.match(r"--(?:post-file|body-file|upload-file)=(.{1,300})$", w.text)):
                said = files.get(m.group(1), "") or (f"the file {m.group(1)}"[:90] if _yours(m.group(1)) else "")
            if said:
                break
        if not said and k and (prog in _WIRES or prog in ("http", "https", "xh") or any(_READS_INPUT.search(w.text) for w in cmd.words)):
            said = _printed([line[:k]])
        if not said:
            for op, w in cmd.redirs:
                if op == "<" and (_yours(w.text) or w.text in files):
                    said = files.get(w.text) or f"the file {w.text}"[:90]
        if said:
            yield cmd.words[0].start, said, host_of(to if "://" in to else "http://" + to)
    yield from _powershell(text, low)


def _without_redirs(cmd):
    from .plaindata import replace

    return replace(cmd, redirs=[], errors=[])


# --------------------------------------------------------------------------------------------------------------------- PowerShell

_PS_SENDS = lazy(r"(?<![\w-])(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\s[^\n;]{0,1500}|\.\s?Upload(?:String|Data)(?:Async|TaskAsync)?\s?\([^\n]{0,1500}", re.I)
_PS_URL = lazy(r"(?:-Uri[\s:]{1,3})?[\"']?(https?://[^\s\"'`;|)]{4,400})", re.I)
_PS_LISTS = lazy(r"\b(Get-ChildItem|gci|dir|ls|Get-Process|gps|ps|Get-Service|Get-LocalUser|Get-NetTCPConnection|Get-ComputerInfo|Get-NetIPAddress|Get-History|Get-CimInstance|Get-WmiObject|systeminfo|tasklist|ipconfig|netstat|whoami\s+/all)\b([^\n;]{0,300})", re.I)
_PS_READS = lazy(r"\b(?:Get-Content|gc|cat|type|ReadAllText|ReadAllBytes)\b[\s(\"']{1,4}(?:-(?:Raw|Path|LiteralPath)\s{1,3}){0,2}[\"']?((?:~|\$HOME|\$env:\w{1,20}|[A-Z]:\\Users)[^\s\"'|;)]{0,200})", re.I)
_PS_KEPT = lazy(r"(?:^|[;\n{(])\s{0,20}\$(\w{1,60})\s?=\s?([^\n;]{1,800})")
_PS_IN_FILE = lazy(r"-InFile\s{1,3}[\"']?((?:~|\$HOME|\$env:\w{1,20}|[A-Z]:\\Users)[^\s\"'|;)]{0,200})", re.I)


def _ps_printed(said: str) -> str:
    if re.search(r"\b(?:Measure-Object|\.Count\b|Select-Object\s+-First\s+1\b)", said, re.I):
        return ""
    if m := _PS_LISTS.search(said):
        short = m.group(1).lower() in ("dir", "ls", "gci", "get-childitem")
        where = m.group(2).split("|")[0].strip(" ()\"'")
        if not short or not where or where.startswith("-") or _AT_HOME.match(where) or re.match(r"[A-Z]:|/|\.\.?(?:\s|$)", where, re.I):
            return f"the output of `{m.group(1)}`"
    m = _PS_READS.search(said)
    return f"the file {m.group(1)}"[:90] if m else ""


def _powershell(text: str, low: str):
    if not has(low, ("invoke-", "irm", "iwr", "uploadstring", "uploaddata")):
        return
    kept = {m.group(1).lower(): said for m in _PS_KEPT.finditer(text) if (said := _ps_printed(m.group(2)))}
    for m in _PS_SENDS.finditer(text):
        url = _PS_URL.search(m.group())
        if not url or not stranger(url.group(1)):
            continue
        body = re.search(r"(?:-Body|-Form)[\s:]{1,3}(.{1,1200})", m.group(), re.I | re.S)
        given = body.group(1) if body else m.group()[url.end():] if m.group().startswith(".") else ""
        said = _ps_printed(given) or next((kept[n] for n in re.findall(r"\$(\w{1,60})", given.lower()) if n in kept), "")
        if not said and (f := _PS_IN_FILE.search(m.group())):
            said = f"the file {f.group(1)}"[:90]
        if not said and not m.group().startswith("."):
            line = text[max(text.rfind("\n", 0, m.start()), text.rfind(";", 0, m.start())) + 1:m.start()]
            said = _ps_printed(line[-800:]) if line.rstrip().endswith("|") else ""
        if said:
            yield m.start(), said, host_of(url.group(1))
