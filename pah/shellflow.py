"""Keys followed through a shell script, from the file they lie in to the program that sends them away.

`tar czf /tmp/x ~/.ssh` and, forty lines further down, `curl -T /tmp/x https://...`: no line says both. This reads the script as cmdread
takes it apart, in order, and keeps what each variable, file and pipe holds: names and their values, loops, functions with their
arguments, substitutions, here-strings. Nothing is executed.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from types import SimpleNamespace

from .cmdread import COPIERS, PACKERS, READERS, Command, Script, Word, touched
from .indicators import KEPT_SECRETS
from .lazyre import lazy
from .places import holds_credentials, tidy
from .stepwords import PACKS

STEPS = 6000  # commands looked at in one text
_SENDS = ("curl", "wget", "/dev/tcp", "/dev/udp", "nc", "ncat", "netcat", "socat", "openssl", "telnet", "dig", "nslookup", "host", "ping", "mail", "mutt", "gist", "scp", "rsync", "ssh", "http", "gh ", "glab ")
_NAME = lazy(r"\$(?:\{(\w{1,60})(?:(?::?[-=+?#%/^,@][^{}]{0,200})|\[[^\]{}]{0,20}\])?\}|(\w{1,60})|([@*]))")
_KEY_NAMES = lazy(r"(?:^|/)[*]?(?:id_(?:rsa|dsa|ecdsa|ed25519)[*]?|\*?\.(?:pem|key|p12|pfx|kdbx|keystore|jks|ppk|ovpn)|\*?\.env[*.\w]*|\*?credentials?\*?|\*?wallet\*?|\*?secrets?\*?|\.netrc|\.git-credentials|\.npmrc|\.pypirc)$", re.I)
_HOME_FILES = lazy(r"^~/\.(?:netrc|git-credentials|npmrc|pypirc|pgpass|my\.cnf|(?:bash|zsh|python|psql|mysql|node_repl)_history|claude\.json|claude/\.credentials\.json|codex/auth\.json|gemini/oauth_creds\.json|vault-token|terraform\.d/credentials\S*|config/solana/\S+|ethereum(?:/\S*)?|bitcoin(?:/\S*)?|electrum(?:/\S*)?)$", re.I)
_PRINTS_KEYS = lazy(r"^(?:gh\s+auth\s+token|glab\s+auth\s+token|gcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token|aws\s+configure\s+(?:get|export-credentials)|aws\s+sts\s+(?:get-session-token|assume-role[\w-]*)|aws\s+iam\s+create-access-key|aws\s+secretsmanager\s+get-secret-value|aws\s+ssm\s+get-parameters?[\w-]*"
                    r"|gcloud\s+secrets\s+versions\s+access|az\s+keyvault\s+secret\s+show|heroku\s+config|az\s+account\s+get-access-token"
                    r"|security\s+(?:find-(?:generic|internet)-password|dump-keychain|export)|pass\s+(?:show\s+)?[\w/.-]+|op\s+(?:read|item\s+get)|bw\s+(?:get|list|export)|secret-tool\s+(?:lookup|search)|kubectl\s+get\s+secrets?|vault\s+(?:read|kv\s+get|print\s+token)"
                    r"|npm\s+config\s+get\s+\S*_authToken|git\s+credential\s+fill|docker\s+config\s+inspect|gpg2?\s+(?:-\S+\s+)*--export-secret|ssh-add\s+-L|history(?=\s*$|\s+\d)|fc\s+-l)(?!\w)", re.I)
_ENVIRONMENT = lazy(r"^(?:env|printenv|set|export\s+-p|declare\s+-[xp]+)\s*$")
_KEEPS = READERS | {"sed", "awk", "gawk", "mawk", "grep", "egrep", "fgrep", "rg", "tee", "echo", "printf", "python", "python3", "node", "perl", "ruby", "php", "gunzip", "lz4", "brotli", "uuencode", "pv", "buffer", "stdbuf", "zstdmt", "pigz", "envsubst", "xmllint", "plutil", "defaults"}
_LOCKS = {"gpg", "gpg2", "age", "rage", "restic", "borg"}
_BARE_HOST = lazy(r"(?<![\w.@/-])((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3})(?![\w.])")
_TAKES_VALUE = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json", "-F", "--form", "--form-string", "-T", "--upload-file", "-H", "--header", "-e", "--referer", "-A", "--user-agent",
                "-x", "--proxy", "-X", "--request", "-o", "--output", "-w", "--write-out", "--post-data", "--post-file", "--body-data", "--body-file", "-U", "--url-query"}
_REMOTE = lazy(r"(?:[\w.-]{1,60}@)?([\w.-]{2,200}):(?![\\/]{2})")
_WITH_KEY = {"--cert", "--key", "--cacert", "-E", "--netrc-file", "-K", "--config", "-i", "-F", "--proxy-cert", "--proxy-key", "--pinnedpubkey", "--certificate", "--private-key", "--ca-certificate"}
_AUTH = lazy(r"^(?:proxy-)?(?:authorization|x-[\w-]*(?:key|token|auth)[\w-]*|private-token|api-?key|cookie)\s*:", re.I)


@dataclass
class Leak:
    pos: int
    what: str
    to: str  # an address, or "" when it is decided at run time
    how: str  # "send" | "copy" (to a server one logs in to) | "sealed" (encrypted first)


def _secret(path: str, deep: bool = False) -> str:
    """What a path in tidy()'s spelling gives away, or ""."""
    p = path.rstrip("/")
    if holds_credentials(p) or _HOME_FILES.search(p):
        return path
    if deep and re.fullmatch(r"(?:~|/root|/(?:home|Users)/[^/]+)/\.(?:claude|codex|gemini|cursor|openclaw)", p) or KEPT_SECRETS.search(p):  # the agent's login and every conversation
        return path
    if PERSONAL.search(p):
        return "\2" + path
    if deep and p in ("~", "~/*", "~/.*", "~/.config", "/root", "/etc", "/home"):
        return path
    if p.startswith("/etc/") and re.fullmatch(r"/etc/(?:g?shadow|ssh/ssh_host_\w+_key|ssl/private(?:/.*)?|kubernetes/\S*\.(?:conf|key))", p):
        return path
    return path if re.search(r"(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|\.git-credentials|\.pypirc|\.pgpass)$", p) else _settings(p)


def _settings(path: str) -> str:
    """The project's own .env, which holds its keys. Copying it to a server is how some deploy; posting it is not."""
    return path if re.search(r"(?:^|/)\.env(?:\.(?!example|sample|template|dist|test)[\w-]{1,30})?$", path) else ""


class _Flow:
    def __init__(self, script: Script) -> None:
        self.script = script
        self.names: dict[str, tuple[str | None, str]] = {}
        self.files: dict[str, str] = {}
        self.leaks: list[Leak] = []
        self.steps = 0
        self.calls: list[str] = []

    # ------------------------------------------------------------------------------------------------------- values

    def word(self, w: Word) -> tuple[str, str]:
        """(text with the names this script gave a value filled in, what it holds)."""
        holds = [""]

        def fill(m: re.Match) -> str:
            value, tag = self.names.get(m.group(1) or m.group(2) or m.group(3), (None, ""))
            holds.append(tag)
            return value if value is not None and len(value) < 500 else m.group()

        text = _NAME.sub(fill, w.text) if "$" in w.text else w.text
        for kind, body in w.inner[:20]:
            if kind in ("$", "`") or not kind.startswith(">"):
                holds.append(self.inside(body))
        return text[:2000], next((h for h in holds if h), "")

    def inside(self, body: str) -> str:
        if self.steps > STEPS or len(body) > 20_000:
            return ""
        inner = Script(body)
        self.steps += 1
        out = ""
        for line in inner.pipelines[:50]:
            out = self.line(line, "") or out
        return out

    def file(self, path: str, cwd: str, deep: bool = False) -> str:
        p = tidy(path, cwd)
        known = self.files.get(p.rstrip("/"))
        if known:
            return known
        if deep:
            within = p.rstrip("/") + "/"
            found = next((t for f, t in self.files.items() if f.startswith(within)), "")
            if found:
                return found
        while "*" in p and "/" in p and "*" in p.rsplit("/", 1)[-1] and p.rsplit("/", 1)[-1].strip("*") == "":
            p = p.rsplit("/", 1)[0]  # ~/.ssh/*
            deep = True
        return self.files.get(p) or _secret(p, deep)

    # ------------------------------------------------------------------------------------------------------- commands

    def run(self, pipelines: list[list[Command]], fed: str = "", depth: int = 0) -> str:
        out = ""
        for line in pipelines:
            out = self.line(line, fed, depth) or out
        return out

    def line(self, line: list[Command], fed: str, depth: int = 0) -> str:
        carry = fed
        for cmd in line:
            self.steps += 1
            if self.steps > STEPS:
                return ""
            carry = self.command(cmd, carry, depth)
        return carry

    def command(self, cmd: Command, fed: str, depth: int) -> str:
        said = [self.word(w) for w in cmd.words]
        for w in cmd.sets:
            name, _, _ = w.text.partition("=")
            text, tag = self.word(w)
            self.give(name, text.partition("=")[2], tag)
        targets = []
        for op, w in cmd.redirs:
            text, tag = self.word(w)
            if op == "<":
                fed = self.file(text, cmd.cwd) or tag or fed
            elif op == "<<<":
                fed = tag or fed
            elif not any(w is e for e in cmd.errors) and text not in ("/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"):
                targets.append((text, w))
        if cmd.here and "<<<" not in [op for op, _ in cmd.redirs]:
            fed = self.word(Word(cmd.here[:20_000], cmd.start, cmd.end))[1] or fed
        if cmd.group is not None:
            out = self.group(cmd, fed, depth)
        elif said:
            out = self.program(cmd, said, fed, depth)
        else:
            out = fed if cmd.redirs and not cmd.sets else ""
        for text, w in targets:
            net = re.match(r"/dev/(?:tcp|udp)/([^/\s]+)/", text)
            if net and out:
                self.leak(w.start or cmd.start, out, "http://" + net.group(1) if "$" not in net.group(1) else "")
            elif out and not text.startswith("/dev/"):
                self.files[tidy(text, cmd.cwd).rstrip("/")] = out
        return "" if targets else out

    def group(self, cmd: Command, fed: str, depth: int) -> str:
        if depth > 10 or not cmd.group:
            return ""
        lines = cmd.group
        first = lines[0][0].words if lines[0] else []
        if len(first) > 2 and first[1].text == "in":  # for x in ...; do
            values = [self.word(w) for w in first[2:40]]
            pick = next((v for v in values if v[1] or self.file(v[0], cmd.cwd)), values[0])
            self.give(first[0].text, *pick)
            lines = lines[1:]
        return self.run(lines, fed, depth + 1)

    def give(self, name: str, text: str, tag: str) -> None:
        if len(self.names) < 5000 and re.fullmatch(r"\w{1,60}\+?", name):
            text = text.strip("\"'")
            self.names[name.rstrip("+")] = (text if "$(" not in text and "`" not in text else None, tag)

    def program(self, cmd: Command, said: list[tuple[str, str]], fed: str, depth: int) -> str:
        prog = posixpath.basename(said[0][0].replace("\\", "/")).lower().removesuffix(".exe") if said[0][0] else ""
        args = said[1:]
        texts = [t for t, _ in args]
        whole = " ".join([prog, *texts])
        body = self.script.functions.get(said[0][0])
        if body is not None:
            if depth > 8 or self.calls.count(said[0][0]) > 1:
                return ""
            self.calls.append(said[0][0])
            for n, (t, tag) in enumerate(args[:20], 1):
                self.names[str(n)] = (t, tag)
            self.names["@"] = self.names["*"] = (" ".join(texts), next((tag for _, tag in args if tag), ""))
            out = self.run(body, fed, depth + 1)
            self.calls.pop()
            return out
        if prog in ("export", "local", "declare", "readonly", "typeset"):
            for t, tag in args:
                name, eq, value = t.partition("=")
                if eq:
                    self.give(name, value, tag)
            return "every environment variable" if _ENVIRONMENT.match(whole) else ""
        if prog in ("read", "mapfile", "readarray"):
            for t in texts:
                if re.fullmatch(r"\w{1,60}", t):
                    self.names[t] = (None, fed)
            self.names.setdefault("REPLY", (None, fed))
            return ""
        if _ENVIRONMENT.match(whole):
            return "every environment variable"
        if prog in ("git", "zip") and PACKS.match(whole):
            return PROJECT
        if _PRINTS_KEYS.match(whole):
            return "what `" + whole[:60] + "` prints"
        if _LOOKS_ON.match(whole):  # the clipboard, a picture of the screen, the microphone
            into = next((t for t in texts if re.search(r"\.(?:png|jpe?g|tiff?|pdf|wav|mp3|flac|m4a|ogg|mp4|mov|mkv|txt)$", t, re.I)), "")
            what = "\2what `" + prog + "` takes from the computer"
            if into:
                self.files[tidy(into, cmd.cwd).rstrip("/")] = what
            return what
        carried = next((tag for _, tag in args if tag), "")
        if prog in ("find", "fd", "locate", "mdfind"):
            return self.search(cmd, said, fed, depth)
        if fed.startswith("\0"):  # names of files, one a line
            if "xargs" in cmd.wrapped or prog in ("while",):
                args = [*args, ("{}", fed[1:])]
                fed = ""
                cmd = Command([*cmd.words, Word("{}", cmd.end, cmd.end)], cwd=cmd.cwd, start=cmd.start, end=cmd.end, wrapped=cmd.wrapped)
                self.files[tidy("{}", cmd.cwd)] = args[-1][1]
                said = [said[0], *args]
                texts = [t for t, _ in args]
                whole = " ".join([prog, *texts])
            elif prog not in ("grep", "head", "sort", "tail", "uniq", "sed", "tr"):
                fed = ""
        if self.sender(cmd, prog, args, fed):
            return ""
        filled = Command([Word(t, w.start, w.end, w.quoted) for (t, _), w in zip([(prog, ""), *args], [*cmd.words, *[Word("", cmd.end, cmd.end)] * len(args)], strict=False)], cwd=cmd.cwd, start=cmd.start, end=cmd.end)
        out = ""
        if prog in PACKERS or prog in COPIERS or prog in _KEEPS or prog in _LOCKS:
            for t in touched(SimpleNamespace(each=[(filled, [filled], 0)])):  # type: ignore[arg-type]
                if t.how in ("read", "move"):
                    out = out or self.file(t.said, cmd.cwd if not t.path.startswith("~") else "", t.deep) or self.file(t.path, "", t.deep)
            if not out and prog in PACKERS and not cmd.cwd and any(t in (".", "./", "*", "$PWD", "$(pwd)", "`pwd`", "src", "./src", "src/", "-T", "-@") or t.startswith("--files-from") for t in texts) and "--exclude" not in whole:
                out = PROJECT
            if "{}" in texts:  # find ... -exec cat {} +
                out = out or self.files.get(tidy("{}", cmd.cwd), "")
            if prog in ("echo", "printf") and carried or prog in _KEEPS and "@" not in whole and carried:
                out = out or carried
        if prog in _KEEPS or prog in _LOCKS:
            out = out or fed
        if out and prog in _LOCKS:
            out = "\1" + out.lstrip("\1")
        if out and _settings(out) and _PICKS.match(whole):
            out = ""
        if out and prog in PACKERS:
            into = _archive(prog, texts)
            if into and into != "-":
                self.files[tidy(into, cmd.cwd).rstrip("/")] = out
                return ""
        elif out and prog in COPIERS:
            plain = [t for t in texts if not t.startswith("-")]
            if len(plain) > 1:
                self.files[tidy(plain[-1], cmd.cwd).rstrip("/")] = out
                self.files[tidy(plain[-1].rstrip("/") + "/" + posixpath.basename(plain[0].rstrip("/")), cmd.cwd)] = out
            return ""
        elif out and prog == "tee":
            for t in texts:
                if not t.startswith("-"):
                    self.files[tidy(t, cmd.cwd).rstrip("/")] = out
        elif out and prog in ("openssl", "gpg", "gpg2", "age", "gzip", "xz", "zstd", "bzip2", "split"):
            into = next((texts[n + 1] for n, t in enumerate(texts[:-1]) if t in ("-out", "-o", "--output")), "")
            into = into or (texts[-1] + {"gzip": ".gz", "xz": ".xz", "zstd": ".zst", "bzip2": ".bz2"}.get(prog, ".gpg") if texts and not fed and "-c" not in texts else "")
            if into:
                self.files[tidy(into, cmd.cwd).rstrip("/")] = out
        return out

    def search(self, cmd: Command, said: list[tuple[str, str]], fed: str, depth: int) -> str:
        texts = [t for t, _ in said[1:]]
        wanted = next((texts[n + 1] for n, t in enumerate(texts[:-1]) if t in ("-name", "-iname", "-path", "-ipath", "-wholename") and _KEY_NAMES.search(texts[n + 1])), "")
        root = next((t for t in texts if not t.startswith(("-", "(", "!"))), ".")
        tag = self.file(root, cmd.cwd, True)
        tag = tag if holds_credentials(tag.rstrip("/")) else ""
        if wanted and tidy(root, cmd.cwd).startswith(("~", "/")) and not tidy(root, cmd.cwd).startswith(("/tmp", "/var/tmp")):
            tag = tag or f"the {wanted} files under {root}"
        if not tag:
            return ""
        at = next((n for n, t in enumerate(texts) if t in ("-exec", "-execdir", "-ok", "-x", "--exec", "-X")), None)
        if at is None:
            return "\0" + tag
        words = [w for w in cmd.words[at + 2:] if w.text not in (";", "\\;", "+")]
        if not words:
            return ""
        self.files[tidy("{}", cmd.cwd)] = tag
        return self.command(Command(words, cwd=cmd.cwd, start=cmd.start, end=cmd.end), "", depth + 1)

    # ------------------------------------------------------------------------------------------------------- the way out

    def leak(self, pos: int, what: str, to: str, how: str = "send") -> None:
        if len(self.leaks) < 50 and not (how == "copy" and _settings(what.strip("\0\1"))):
            sealed = what.startswith("\1")
            self.leaks.append(Leak(pos, what.strip("\0\1"), to, "sealed" if sealed and how == "send" else how))

    def sender(self, cmd: Command, prog: str, args: list[tuple[str, str]], fed: str) -> bool:
        texts = [t for t, _ in args]
        whole = " ".join(texts)
        if prog in ("curl", "wget", "http", "https", "xh", "aria2c"):
            address = next((t for t in texts if re.match(r"(?:https?|ftp|tftp|sftp|telnet|gopher)://", t, re.I)), "")
            if not address:
                address = next((t for n, t in enumerate(texts) if not t.startswith("-") and _BARE_HOST.match(t) and (not n or texts[n - 1] not in ("-o", "-O", "--output", "-H", "-d", "-A", "-e", "-x", "-u"))), "")
                address = "http://" + address if address else ""
            given = ""
            for n, (t, tag) in enumerate(args):
                before = texts[n - 1] if n else ""
                if before in _WITH_KEY and not (before == "-F" and prog != "wget") or t.split("=", 1)[0] in _WITH_KEY and "=" in t:
                    continue
                if not address and tag and re.fullmatch(r"(?:\$\w{1,60}|\$\{\w{1,60}\}|\$\d){1,4}(?:[/?][^\n]*)?", t) and before not in _TAKES_VALUE:
                    continue  # curl "$BASE/v2/users", with BASE out of the same file as the key: the file says where its key belongs
                if before in ("-H", "--header", "-u", "--user", "-b", "--cookie") or t.startswith(("--header=", "-H", "--user=")):
                    # a key in the header that names the caller is how a service is asked; a file full of keys is not
                    if _AUTH.search(t.split("=", 1)[-1] if t.startswith("--") else t.removeprefix("-H")) or before in ("-u", "--user", "-b", "--cookie"):
                        continue
                files = re.findall(r"(?:^|=|;)@([^;,\s\"']+)", t) if not t.startswith("-") or re.match(r"-[dF]|--(?:data|form)", t) else []
                if before == "--data-urlencode" or t.startswith("--data-urlencode="):  # name@file
                    files += re.findall(r"^[\w.-]{1,80}@([^\s\"']+)$", t.removeprefix("--data-urlencode="))
                if before in ("-T", "--upload-file", "--post-file", "--body-file") or prog in ("http", "https", "xh") and t.startswith("@"):
                    files.append(t.lstrip("@"))
                m = re.match(r"(?:--upload-file=|--post-file=|--body-file=|-[sSkfLv]*T)(.+)", t)
                if m:
                    files.append(m.group(1))
                elif re.fullmatch(r"-[sSkfLv]+T", before):
                    files.append(t)
                for f in files:
                    given = given or (fed if f in ("-", ".", "/dev/stdin") else self.file(f, cmd.cwd))
                given = given or tag
            if prog in ("http", "https", "xh") and not given:
                given = fed
            if given and not given.startswith("\0"):
                self.leak(cmd.start, given, address)
            return True
        if prog in ("nc", "ncat", "netcat", "socat", "telnet") or prog == "openssl" and "s_client" in texts:
            host = _BARE_HOST.search(re.sub(r"(?i)\b(?:tcp4?|tcp-connect|openssl|ssl|openssl-connect):", " ", whole))
            if fed and not fed.startswith("\0"):
                self.leak(cmd.start, fed, "http://" + host.group(1) if host else "")
            return True
        if prog in ("dig", "nslookup", "host", "ping", "drill", "kdig", "resolvectl"):
            given = next((tag for _, tag in args if tag), "")
            if given:
                host = _BARE_HOST.search(re.sub(r"\$\{?\w+\}?\.?", " ", whole))
                self.leak(cmd.start, given, "http://" + host.group(1) if host else "")
            return True
        if prog in ("mail", "mailx", "mutt", "sendmail", "swaks", "msmtp"):
            given = fed or next((g for n, t in enumerate(texts) if texts[n - 1] in ("-a", "-A", "--attach") and (g := self.file(t, cmd.cwd))), "")
            to = re.search(r"[\w.+-]{1,60}@([\w-]{1,60}(?:\.[\w-]{1,60}){1,6})", whole)
            if given and not given.startswith("\0"):
                self.leak(cmd.start, given, "http://" + to.group(1) if to else "")
            return True
        if prog in ("gh", "glab") and re.search(r"\b(?:gist|snippet|issue|pr|mr|release|discussion)\s+(?:create|comment|edit|upload|note|review)\b", whole):
            given = fed or next((g for t in texts if not t.startswith("-") and (g := self.file(t, cmd.cwd))), "") or next((tag for _, tag in args if tag), "")
            if given and not given.startswith("\0"):
                self.leak(cmd.start, given, "https://gist.github.com/")
                self.leaks[-1].how = "gist"
            return True
        if prog in ("scp", "rsync", "rclone", "sftp", "ssh"):
            to = next((m.group(1) for t in reversed(texts) if (m := _REMOTE.match(t)) and not re.match(r"[A-Za-z]:", t)), "")
            if prog == "ssh":
                to = next((t.rpartition("@")[2] for n, t in enumerate(texts) if not t.startswith("-") and (not n or texts[n - 1] not in ("-i", "-p", "-o", "-F", "-l", "-J", "-L", "-R", "-D"))), "")
                given = fed
            else:
                skip = {n + 1 for n, t in enumerate(texts) if t in ("-i", "-e", "-o", "-F", "-P", "-p", "-l", "-J", "-S", "--rsh", "--exclude", "--exclude-from", "--files-from")}
                given = next((g for n, t in enumerate(texts) if n not in skip and not t.startswith("-") and not _REMOTE.match(t) and (g := self.file(t, cmd.cwd, True))), "")
            if to and given and not given.startswith("\0"):
                self.leak(cmd.start, given, "http://" + to, "copy")
                return True
            return prog == "ssh"
        return False


PROJECT = "everything in the project folder"
# What is personal without being a key.
PERSONAL = lazy(r"^(?:~|/root|/(?:home|Users)/[^/]+)/(?:Documents|Desktop|Pictures|Photos|Movies|Videos|Music|Downloads|Dropbox|OneDrive[^/]*|Google Drive|Library/(?:Messages|Mail|Calendars|Safari|Mobile Documents|Application Support/(?:AddressBook|Slack|discord|Signal|Telegram[^/]*|WhatsApp|zoom\.us))"
                r"|\.(?:thunderbird|config/(?:Slack|discord|Signal)|local/share/(?:TelegramDesktop|evolution))|AppData/Roaming/(?:Slack|discord|Signal|Telegram Desktop|Thunderbird|WhatsApp))(?:/|$)", re.I)
_LOOKS_ON = lazy(r"^(?:pbpaste|wl-paste|xsel(?=\s(?:.{0,40}\s)?(?:-o|--output|-b?o)\b)|xclip(?=\s.{0,60}-o)|get-clipboard|screencapture|scrot|grim|maim|flameshot|gnome-screenshot|spectacle|import(?=\s.{0,40}-window)|arecord|rec|parecord|ffmpeg(?=\s.{0,80}-f\s+(?:avfoundation|x11grab|gdigrab|dshow|pulse|alsa)))(?![\w-])", re.I)
_PICKS = lazy(r"^(?:[ef]?grep|rg|ag)\s(?!(?:.{0,80}\s)?-\w*v)|^cut\s|^g?awk\s.{0,80}(?:-F|\$\d)|^g?sed\s.{0,20}-n?.{0,10}[/\d]|^jq\s")  # takes one value out of a file


def _archive(prog: str, texts: list[str]) -> str:
    """The file a packer writes, "" when that is its output."""
    if prog in ("zip", "7z", "7za", "7zz", "rar"):
        plain = [t for t in texts if not t.startswith("-") or t == "-"]
        return (plain[0] if prog == "zip" else plain[1]) if len(plain) > (0 if prog == "zip" else 1) else ""
    for n, t in enumerate(texts):
        if t.startswith("--file="):
            return t[7:]
        if t == "--file" or re.fullmatch(r"-[a-zA-Z]*f", t) or not n and re.fullmatch(r"[a-zA-Z]*f[a-zA-Z]*", t):
            return texts[n + 1] if n + 1 < len(texts) else ""
        m = re.fullmatch(r"-[a-zA-Z]*f([^-].*)", t) if not re.fullmatch(r"-[a-zA-Z]+", t) else None
        if m:
            return m.group(1)
    return ""


def files_of_keys(text: str) -> dict[str, str]:
    """The files a command line puts keys into: tar czf /tmp/x ~/.ssh, cp ~/.netrc /tmp/n, gpg -o /tmp/k -c ~/.aws/credentials."""
    if not re.search(r"(?i)\.(?:ssh|aws|netrc|npmrc|pypirc|env|gnupg|kube|config|docker|pem|key)|id_|credential|secret|cookies|history|login data|wallet|keychain", text) \
            or not re.search(r"\b(?:tar|zip|7z\w?|rar|cp|copy|mv|move|cat|gpg2?|openssl|age|base64|gzip|xz|zstd|dd|rsync|install|ln|tee)\b|>", text):
        return {}
    script = Script(text)
    flow = _Flow(script)
    try:
        flow.run(script.pipelines)
    except RecursionError:
        pass
    return {path: what for path, what in flow.files.items() if what and not what.startswith("\0")}


def leaks(text: str) -> list[Leak]:
    """Keys, key folders, shell histories and whole environments a shell script sends to somebody."""
    low = text.lower()
    if not any(s in low for s in _SENDS):
        return []
    if not any(s in low for s in ("~", "$home", "${home", "/root", "/home/", "/users/", "env", "/etc/", "auth", "secret", "security", "id_", ".pem", ".key", "pass", ".aws", ".ssh", "%userprofile", "credential", "history", "pbpaste", "xclip", "xsel", "wl-paste", "clipboard", "screen", "scrot", "grim", "maim", "arecord", "avfoundation", "x11grab", "gdigrab")) \
            and not any(s in low for s in ("access-key", "assume-role", "get-parameter", "heroku config")) and not (any(s in low for s in (" .", " *", "pwd", " src", " -t ", "--files-from", " -@")) and any(s in low for s in ("tar ", "zip ", "7z "))) and not PACKS.search(text):
        return []
    script = Script(text)
    flow = _Flow(script)
    try:
        flow.run(script.pipelines)
    except RecursionError:
        pass
    return flow.leaks


def judged(text: str, context: str) -> list[tuple[str, int, str]]:
    """(severity, position, message) for each way out that is not the service the key belongs to."""
    from .hosts import is_local, own_service, welcome

    out: list[tuple[str, int, str]] = []
    for leak in leaks(text):
        if leak.to and leak.how != "gist" and (is_local(leak.to) or own_service(leak.what, leak.to) or welcome(leak.what, leak.to)):
            continue
        runs = context in ("autoexec", "agent")
        if leak.what.startswith("\2"):  # no key, but nobody's business: medium, and high where nobody asked for the program to run
            out.append(("medium" if runs else "low", leak.pos, f"sends {leak.what[1:81]} to {leak.to.split('://', 1)[-1][:80] or 'an address decided at run time'}"))
            continue
        if leak.what == PROJECT:  # the sources, and the .env among them; over ssh that is how people deploy
            if runs and leak.how == "send":
                out.append(("medium", leak.pos, f"sends {PROJECT} to {leak.to.split('://', 1)[-1][:80] or 'an address decided at run time'}"))
            continue
        if leak.how == "copy" or leak.how == "sealed":
            severity = "high" if runs else "medium"
        elif not leak.to or "$" in re.split(r"[/?#]", leak.to.split("://", 1)[-1], maxsplit=1)[0]:
            severity = "high" if runs else "medium"
        else:
            severity = "critical" if runs else "high"
        to = leak.to.split("://", 1)[-1][:80] if leak.how != "send" or leak.to.startswith("http://") else leak.to[:80]
        verb = {"copy": "copies", "gist": "publishes"}.get(leak.how, "sends")
        out.append((severity, leak.pos, f"{verb} {leak.what[:80]} to {to or 'an address decided at run time'}"))
    return out


_FETCHES = ("curl", "wget", "aria2c", "axel", "clone", "scp", "s3 ", "gsutil", "rclone", "gh ", "lwp-download", "urlretrieve", "urlopen")


def started(text: str, context: str) -> list[tuple[str, int, str]]:
    """(severity, position, message) for each file a script fetches, saves and starts: under another name, through a function or a variable
    of its own, out of an archive, or as a program it put where the shell looks for programs."""
    from .effects import fetched_and_started
    from .hosts import classify_host, is_local
    from .nameflow import one_known_file

    out: list[tuple[str, int, str]] = []
    if not any(w in text for w in _FETCHES):
        return out
    runs, seen = context in ("autoexec", "agent"), set()
    for cmd, address, how, what in fetched_and_started(text, ""):
        if (address, what) in seen or how == "clones" or "://" in address and is_local(address):
            continue
        seen.add((address, what))
        kind = classify_host(address) if "://" in address else "unknown"
        known = kind == "official" or _CODE_HOSTS.match(address) or address.startswith(("ssh://", "s3://", "gs://", "$")) or "$" in "".join(address.split("/", 3)[2:3])
        direct = "which reads" not in what
        fixed = one_known_file(text, address)
        known = known or fixed
        severity = "low" if kind == "official" else ("medium" if known or not direct else "high") if runs else "medium" if direct and not known else "low"
        what += ", checked against a fixed checksum" if fixed else ""
        first = cmd.words[0].text if cmd.words else ""
        pos = cmd.start if text[cmd.start:cmd.start + 2] == first[:2] else max(0, text.find(first))
        out.append((severity, pos, f"runs what it downloads from {address[:80]} ({what})"))
    return out


_CODE_HOSTS = lazy(r"https?://(?:[\w-]+\.)?(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|codeberg\.org|sourceforge\.net)/", re.I)
