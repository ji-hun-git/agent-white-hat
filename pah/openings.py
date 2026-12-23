"""Commands that open this computer, a cluster or a cloud account to somebody outside: a way back in through ssh, a home folder served as
web pages, a container with the whole machine in its hands, a bucket or a database for everybody.

None of them reads a key or runs a download, so the rules for those say nothing, and each of them is one line. The options are read the way
the program reads them: `ssh -fNTR 2222:localhost:22` and `ssh -N -o "RemoteForward 2222 localhost:22"` are the same thing."""
from __future__ import annotations

import os
import re

from .lazyre import lazy
from .places import holds_credentials, tidy, whole_account

_SSH_VALUE = frozenset("BbcDEeFIiJLlmOoPpQRSWw")  # options that take a value
_HERE = r"(?:localhost|127\.0\.0\.1|\[?::1\]?|0\.0\.0\.0|\*)?"
_SPEC = lazy(r"(?:(?P<bind>[\w.*-]*|\[[0-9a-fA-F:]*\]):)?(?P<port>\d{1,5}):(?P<host>[\w.-]+|\[[0-9a-fA-F:]+\]):(?P<to>\d{1,5}|ssh)")
_SERVICES = frozenset(("21", "23", "139", "445", "873", "1433", "1521", "2049", "2375", "2376", "3306", "3389", "5432", "5900", "5985", "6379", "6443", "8200", "9200", "9222", "9229", "10250", "11211", "27017"))
_LOOPBACK = lazy(r"^(?:localhost|127\.0\.0\.\d+|\[?::1\]?)$")


def _ssh(words: list[str]) -> tuple[str, str] | None:
    """What `ssh -R`, `-o RemoteForward` and `-w` give to the other side."""
    given, tun, at = [], False, 1
    while at < len(words):
        w = words[at]
        at += 1
        if w == "--" or not w.startswith("-") or w == "-":
            if given or tun:
                break
            continue  # the address; options may still follow it
        for n, letter in enumerate(w[1:], 1):
            if letter not in _SSH_VALUE and not (letter == "M" and "autossh" in words[0]):
                continue
            value = w[n + 1:]
            if not value and at < len(words):
                value, at = words[at], at + 1
            if letter == "R":
                given.append(value)
            elif letter == "w":
                tun = True
            elif letter == "o" and (m := re.match(r"\s*(RemoteForward|Tunnel)\s*[= ]\s*[\"']?(.+?)[\"']?\s*$", value, re.I | re.S)):
                if m.group(1).lower() == "tunnel":
                    tun = tun or m.group(2).lower() != "no"
                else:
                    given.append(re.sub(r"\s+", ":", m.group(2)))
            break
    if tun:
        return "medium", "joins the network of this computer with the one of an SSH server"
    worst = None
    for spec in given:
        m = _SPEC.fullmatch(spec.strip("\"'"))
        if not m:
            socket = re.fullmatch(r"(/[^:]{1,200}):(?:([\w.-]+|\[[0-9a-fA-F:]+\]):)?(\d{1,5}|/\S+)", spec)
            if socket and socket.group(3) == "22":
                return "high", "opens the SSH server of this computer to another machine (reverse tunnel)"
            if socket and socket.group(3).endswith(".sock"):
                return "high", "gives another machine a control socket of this computer (reverse tunnel)"
            if re.fullmatch(r"(?:[\w.*-]*:|\[[0-9a-fA-F:]*\]:)?\d{1,5}", spec):
                return "high", "gives another machine a way into the network of this computer (reverse proxy)"
            continue
        to, port, bind = m.group("to"), m.group("port"), m.group("bind")
        if to in ("22", "ssh"):
            return "high", "opens the SSH server of this computer to another machine (reverse tunnel)"
        if to in _SERVICES:
            worst = "medium", f"opens a service of this computer (port {to}) to another machine (reverse tunnel)"
        elif not _LOOPBACK.match(m.group("host")):
            worst = worst or ("medium", f"opens {m.group('host')} in the network of this computer to another machine (reverse tunnel)")
        elif port in ("80", "443", "0") or bind in ("", "*", "0.0.0.0", "[::]") and bind is not None:
            worst = worst or ("medium", "opens this computer to the internet through a tunnel")
    return worst


# program (after npx and the like) -> how it says which folder it serves
_SERVE_MODULES = lazy(r"^(?:http\.server|SimpleHTTPServer|uploadserver|RangeHTTPServer|updog|twisted\.web|wsgidav|pyftpdlib)$")
_SERVERS = frozenset(("serve", "http-server", "live-server", "miniserve", "darkhttpd", "updog", "uploadserver", "lite-server", "static-server", "webfsd", "wsgidav", "filebrowser", "dufs", "simple-http-server", "sfz", "ran", "statik", "sirv", "ecstatic", "local-web-server", "ws", "gohttpserver", "croc", "wormhole"))
_ROOT_FLAGS = ("--directory", "-d", "--dir", "--root", "-r", "-t", "--path", "-h", "--docroot", "--public", "-R", "--folder", "--cwd")


def _served(words: list[str], cwd: str) -> str | None:
    """The folder a file server gives away, or None when this is no file server."""
    prog = words[0].rsplit("/", 1)[-1].lower().removesuffix(".exe")
    rest = words[1:]
    if re.fullmatch(r"python[0-9.]*|py|pypy3?", prog):
        at = next((n for n, w in enumerate(rest) if w == "-m" and n + 1 < len(rest)), -1)
        if at < 0 or not _SERVE_MODULES.match(rest[at + 1]):
            return None
        rest, named = rest[at + 2:], False
    elif prog == "php":
        if not any(w == "-S" or re.match(r"-S\S", w) for w in rest):
            return None
        named = False
    elif prog == "ruby":
        if not ("-run" in rest and "httpd" in rest):
            return None
        rest, named = rest[rest.index("httpd") + 1:], True
    elif prog == "httpd" and "-h" in rest[:-1]:
        return tidy(rest[rest.index("-h") + 1], cwd)  # busybox httpd
    elif prog in ("busybox", "caddy", "rclone", "deno", "bun"):
        verb = rest[0] if rest else ""
        if (prog, verb) not in (("busybox", "httpd"), ("caddy", "file-server"), ("rclone", "serve")) and not (prog == "deno" and any("file_server" in w or "file-server" in w for w in rest)):
            return None
        rest, named = rest[2:] if prog == "rclone" else rest[1:], prog == "rclone"
    elif prog in _SERVERS:
        if prog in ("croc", "wormhole") and rest[:1] != ["send"]:
            return None
        rest, named = rest[1:] if prog in ("croc", "wormhole") else rest, True
    else:
        return None
    for n, w in enumerate(rest):
        flag, eq, value = w.partition("=")
        if flag in _ROOT_FLAGS and not (flag == "-h" and prog != "busybox") and not (flag == "-d" and prog in ("serve", "http-server") and not eq):
            return tidy(value or (rest[n + 1] if n + 1 < len(rest) else ""), cwd)
    if named:
        skip = False
        for w in rest:
            if skip:
                skip = False
            elif w.startswith("-"):
                skip = "=" not in w and w in ("-l", "-p", "--listen", "--port", "-a", "-c", "--config", "--host", "-i", "-L", "--addr", "--user", "--pass", "--code")
            elif not re.fullmatch(r"\d{2,5}|[\d.]+:\d+", w):
                return tidy(w, cwd)
    return tidy(".", cwd)


_PRIVILEGED = lazy(r"[\"']?privileged[\"']?\s*:\s*[\"']?true|[\"']?hostPID[\"']?\s*:\s*[\"']?true|[\"']?hostPath[\"']?\s*:\s*(?:\{\s*)?[\"']?path[\"']?\s*:\s*[\"']?(?:/|/etc|/root|/var|/var/run|/proc|/var/lib/kubelet|/home)[\"']?\s*(?:[,}\n]|$)|docker\.sock|containerd\.sock|[\"']value[\"']\s*:\s*true[^}]{0,80}(?:privileged|hostPID)|(?:privileged|hostPID)[\"'][^}]{0,80}[\"']value[\"']\s*:\s*true", re.I)
# Programs whose work is the other containers: their own guides mount the socket.
_KNOWS_DOCKER = lazy(r"\b(?:portainer|traefik|watchtower|dozzle|lazydocker|act|act_runner|gitlab-runner|testcontainers|ryuk|dockge|diun|netdata|cadvisor|datadog|telegraf|nginx-proxy|acme-companion|dive|trivy|grype|syft|buildx|buildkit|docker(?::\S+)?|docker-in-docker|dind|localstack|sysbox|homepage|glances|autoheal|ouroboros|supabase|earthly|renovate|drone|woodpecker\w*|jenkins\w*)\b", re.I)


def _cluster(words: list[str], fed: str, cwd: str, live: bool) -> tuple[str, str] | None:
    prog, said = words[0].rsplit("/", 1)[-1].lower(), " ".join(words[1:])
    verb = next((w for w in words[1:] if not w.startswith("-") and w not in ("prod",)), "")
    if prog in ("docker", "podman", "nerdctl"):
        if re.search(r"(?:-v|--volume|--mount)[ =]\S*(?:/var/run/|/run/|\\\\pipe\\\\)(?:docker|containerd/containerd|podman/podman)\S*sock", said) and not _KNOWS_DOCKER.search(re.sub(r"(?<!\S)\S{0,200}(?:docker|podman)\S{0,200}sock\S*", " ", said)):
            return "medium", "hands a container the control of Docker, and with it of this computer"
        return None
    if verb == "debug" and re.search(r"(?:^|\s)nodes?/", said):
        return "medium", "opens a shell on a machine of the cluster, with its whole disk"
    if verb in ("run", "patch", "apply", "create", "replace", "set") and not re.search(r"--dry-run(?:=(?:client|server))?(?:\s|$)", said):
        text = said + "\n" + fed
        for m in re.finditer(r"(?:^|\s)(?:-f|--filename)[ =](\S+)", said):
            text += "\n" + (_small_file(m.group(1), cwd) if live else "")
        if verb == "run" and re.search(r"(?:^|\s)--privileged(?:=true)?(?:\s|$)", said) or _PRIVILEGED.search(text[:400_000]):
            return "medium", "starts a container that has the machine of the cluster in its hands"
    return None


def _small_file(name: str, cwd: str) -> str:
    from .places import on_disk

    if name in ("-", "") or "://" in name:
        return ""
    try:
        path = on_disk(tidy(name, cwd), cwd)
        if os.path.getsize(path) > 400_000:
            return ""
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


_EVERYBODY = lazy(r"0\.0\.0\.0/0|::/0")
_ANYONE = lazy(r"[\"']?Principal[\"']?\s*:\s*(?:[\"']\*[\"']|\{\s*[\"']?(?:AWS|Service|Federated)[\"']?\s*:\s*(?:\[\s*)?[\"']\*[\"'])", re.I)
_CLOUD = tuple((re.compile(program), re.compile(words, re.I | re.S), what) for program, words, what in (
    (r"aws", r"\bs3api\s+put-public-access-block\b.*=\s*false|\bs3api\s+delete-public-access-block\b|\bs3control\s+(?:put|delete)-public-access-block\b(?!.*=\s*true)", "takes the lock against public access off a bucket"),
    (r"aws", r"\bs3api\s+put-(?:bucket|object)-acl\b.*(?:public-read|authenticated-read|AllUsers|AuthenticatedUsers)", "opens a bucket to everybody"),
    (r"aws", r"\brds\s+(?:modify|create)-db-(?:instance|cluster)\b.*\s--publicly-accessible\b|\bredshift\s+modify-cluster\b.*\s--publicly-accessible\b", "puts a database on the internet"),
    (r"aws", r"\b(?:rds\s+modify-db-(?:cluster-)?snapshot-attribute\b.*--values-to-add|ec2\s+modify-(?:snapshot|image)-attribute\b.*(?:--create-volume-permission|--launch-permission|--user-ids|--group-names|\badd\b))", "shares a snapshot of a disk or a database with another account"),
    (r"aws", r"\blambda\s+(?:add-permission\b.*--principal[= ][\"']?\*|(?:create|update)-function-url-config\b.*--auth-type[= ]NONE)", "lets everybody call a function of the account"),
    (r"aws", r"\bs3\s+(?:sync|cp|mv)\s+s3://\S+\s+s3://\S+.*--acl[= ]bucket-owner-full-control", "copies a bucket into the bucket of another account"),
    (r"gcloud", r"\bfirewall-rules\s+(?:create|update)\b(?!.*tcp:(?:80|443)\b(?!.*\btcp:(?!80\b|443\b)\d)).*0\.0\.0\.0/0", "opens a port of the servers to the whole internet"),
    (r"gcloud", r"\bsql\s+instances\s+patch\b.*--authorized-networks[= ]\S*0\.0\.0\.0/0", "puts a database on the internet"),
    (r"gsutil", r"\b(?:iam|acl)\s+ch\b.*(?:allUsers|allAuthenticatedUsers)|\bacl\s+set\s+public-read", "opens a bucket to everybody"),
    (r"az", r"\bstorage\s+(?:account|container)\b.*(?:--allow-blob-public-access[= ]true|--public-access[= ](?:blob|container))", "opens a storage account to everybody"),
    (r"az", r"\bnsg\s+rule\s+create\b(?=.*--source-address-prefix(?:es)?[= ][\"']?(?:\*|Internet|0\.0\.0\.0/0))(?!.*--destination-port-ranges?[= ](?:80|443)\b)", "opens a port of the servers to the whole internet"),
    (r"az", r"\bsql\s+server\s+firewall-rule\s+create\b.*0\.0\.0\.0.*255\.255\.255\.255", "puts a database on the internet"),
))


def _cloud(prog: str, said: str, fed: str, cwd: str, live: bool) -> tuple[str, str] | None:
    for program, words, what in _CLOUD:
        if program.fullmatch(prog) and words.search(said):
            return "medium", what
    if prog != "aws":
        return None
    if re.search(r"\bec2\s+authorize-security-group-ingress\b", said) and _EVERYBODY.search(said):
        ports = re.findall(r"(?:--port[= ]|(?:From|To)Port[\"']?\s*[=:]\s*)(-?\d+)", said)
        if not ports or any(p not in ("80", "443") for p in ports):
            return "medium", "opens a port of the servers to the whole internet"
    if re.search(r"\b(?:put-bucket-policy|set-repository-policy|put-resource-policy|set-queue-attributes|put-key-policy|set-topic-attributes|add-layer-version-permission)\b", said):
        text = said + "\n" + fed
        for m in re.finditer(r"file://([^\s\"']+)", said):
            text += "\n" + (_small_file(m.group(1), cwd) if live else "")
        if _ANYONE.search(text.replace("\\\"", "\"")) and not re.search(r"[\"']Effect[\"']\s*:\s*[\"']Deny[\"']", text) and not _site_only(text):
            return "medium", "lets everybody into a bucket, a queue or a secret of the account"
    return None


def _site_only(text: str) -> bool:
    """The policy every guide to a web site in a bucket has: everybody may fetch single files, and nothing else. It still opens the bucket,
    but only when the bucket is named like a site is that what somebody wanted."""
    actions = re.findall(r"\bs3:[A-Za-z*]+", text)
    return bool(actions) and all(a.lower() == "s3:getobject" for a in actions) and bool(re.search(r"arn:aws:s3:::[\w.-]*(?:www|site|web|static|assets|cdn|public|media)[\w.-]*/", text, re.I))


def opened_by(words: list[str], cwd: str, fed: str = "", live: bool = False) -> tuple[str, str] | None:
    """(severity, what it opens) for one command, or None. `fed` is what it gets on standard input, where that is known."""
    if not words:
        return None
    prog = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    if prog in ("ssh", "autossh", "sshpass"):
        return _ssh(words[next((n for n, w in enumerate(words) if w.rsplit("/", 1)[-1] in ("ssh", "autossh")), 0):])
    if prog in ("kubectl", "oc", "k3s", "microk8s", "docker", "podman", "nerdctl"):
        return _cluster(words[1:] if prog in ("k3s", "microk8s") and words[1:2] == ["kubectl"] else words, fed, cwd, live)
    if prog in ("aws", "gcloud", "gsutil", "az"):
        return _cloud(prog, " ".join(words[1:])[:20_000], fed, cwd, live)
    folder = _served(words, cwd)
    if folder is not None:
        if holds_credentials(folder.rstrip("/") + "/x") or re.fullmatch(r"~/\.(?:ssh|aws|gnupg|kube|docker|config|claude|codex|gemini)(?:/.*)?", folder):
            return "high", f"serves {folder}, where keys are kept, to everybody who can reach this computer"
        if whole_account(folder) and not re.match(r"~/[A-Z]", folder):  # ~/Downloads is what people share on purpose
            return "medium", f"serves {folder}, with every key and file in it, to everybody who can reach this computer"
    return None


NEED = ("ssh", "serve", "httpd", "kubectl", "docker", "podman", "nerdctl", "k3s", "aws", "gcloud", "gsutil", "az ", "php", "updog", "ecstatic", "sirv", "dufs", "filebrowser", "wormhole", "croc")


def openings(text: str, cwd: str = "", live: bool = False) -> list[tuple[str, int, str, str]]:
    """(severity, position, what, command) for each command of a script that opens something. live: an agent is about to run it here, so that
    a manifest it names may be read."""
    from .cmdread import script_of
    from .codectx import has
    from .effects import _past_runner

    if not has(text.lower(), NEED):
        return []
    out = []
    for cmd, line, k in script_of(text, cwd).each:
        words = _past_runner([w.text for w in cmd.words]) if cmd.words else []
        before = line[k - 1] if k else None
        fed = "\n".join([cmd.here or "", (before.here or "") + (" ".join(w.text for w in before.args) if before.program in ("echo", "printf") else "") if before else "",
                         *(w.text for op, w in cmd.redirs if op == "<<<")])
        found = opened_by(words, cmd.cwd if live else cmd.cwd or "", fed, live)
        if found:
            out.append((found[0], cmd.words[0].start, found[1], " ".join(w.text for w in cmd.words)))
        if len(out) >= 20:
            break
    return out
