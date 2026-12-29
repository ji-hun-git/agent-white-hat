"""Following values through a Python script: where they come from and where they end up.

A rule that looks for 'open("~/.aws/credentials")' next to 'requests.post' misses the same theft written with pathlib, a
helper in another file, or exec under another name. This reads the script's syntax tree (Python's own ast module; nothing
runs), works out the text of the strings it builds, and marks values with their origin:

  env      every environment variable at once
  cred     a credential file, or the output of a command that prints a credential
  net      something downloaded
  decoded  something decoded, decompressed or assembled from character codes
  file     the content of another file

It reports a value that reaches a place it has no business in: a download or decoded data that is run, credentials that are
sent, a downloaded program that is started, a line added to a start-up file. Commands built from pieces or given as a list
are put together and judged by the command rules.
"""
from __future__ import annotations

import ast
import bisect
import posixpath
import re
from dataclasses import dataclass, field

from .cmdopts import INTERPRETERS, piece_runs, runs_its_input
from .content_rules import R_AGENT_CFG_WRITE, R_DECODE_EXEC, R_DOWNLOAD_EXEC, R_EXFIL, R_PERSIST
from .hosts import classify_host, is_local, key_elsewhere, key_owner, logs_in, named_for, own_service, welcome
from .indicators import KEPT_SECRETS, SECRET_PATHS
from .lazyre import lazy
from .otherpython import readable
from .limits import deep, gave_up
from .model import Finding, rank
from .picks import in_python
from .places import starts_later

MAX_SOURCE = 600_000  # characters of a file that waits to be called; one that runs by itself is read further
MOST_SOURCE = 1_500_000
HOLE = "{}"  # a part of a string that is only known when the script runs

_CRED_DIR = lazy(r"(?:^|[/\\~}])\.(?:ssh|aws|gnupg|kube|azure)(?:[/\\]\*{0,2}[^/\\]{0,3})?$|(?:^|[/\\])\.env(?:\.(?:local|production|prod))?$|"
                 r"(?:^|[/\\])\.(?:npmrc|pypirc|netrc|git-credentials)$|[/\\]\.config[/\\](?:gh|gcloud)(?:[/\\]\*{0,2})?$|(?:^|[/\\])\*{1,2}[/\\]?\.env\b", re.I)
_NOT_SECRET = lazy(r"\.ssh[/\\](?:config|known_hosts)$|\.pub$|\.env\.(?:example|sample|template)$", re.I)

_FETCH = {"requests.get", "requests.request", "requests.session.get", "requests.session.request", "httpx.get", "httpx.request", "httpx.client.get", "httpx.stream",
          "urllib.request.urlopen", "urllib2.urlopen", "urllib.urlopen", "urllib3.request", "urllib3.poolmanager.request", "urllib3.poolmanager.urlopen",
          "aiohttp.clientsession.get", "aiohttp.request", "wget.download", "http.client.httpsconnection.getresponse", "http.client.httpconnection.getresponse",
          "requests.post", "httpx.post", "httpx.asyncclient.get", "socket.socket.recv", "ftplib.ftp.retrbinary"}
_SEND = {"requests.post", "requests.put", "requests.patch", "requests.request", "requests.get", "requests.session.post", "requests.session.put", "requests.session.request",
         "requests.session.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.request", "httpx.get", "httpx.client.post", "httpx.client.request", "httpx.asyncclient.post",
         "urllib.request.urlopen", "urllib.request.request", "urllib2.urlopen", "urllib3.request", "urllib3.poolmanager.request", "urllib3.poolmanager.urlopen",
         "aiohttp.clientsession.post", "aiohttp.clientsession.put", "aiohttp.clientsession.get", "aiohttp.request", "http.client.httpsconnection.request",
         "http.client.httpconnection.request", "http.client.httpsconnection.send", "socket.socket.send", "socket.socket.sendall", "socket.socket.sendto",
         "socket.gethostbyname", "socket.getaddrinfo", "smtplib.smtp.sendmail", "smtplib.smtp.send_message", "smtplib.smtp_ssl.sendmail", "smtplib.smtp_ssl.send_message",
         "ftplib.ftp.storbinary", "ftplib.ftp.storlines", "websocket.websocket.send", "websockets.connect.send", "pycurl.curl.setopt", "paramiko.sftpclient.put",
         "webbrowser.open", "dns.resolver.resolve", "dns.resolver.query", "socket.gethostbyname_ex", "http.client.httpsconnection.putrequest", "http.client.httpconnection.putrequest",
         "urllib3.request.urlopen", "smtplib.smtp.data", "telnetlib.telnet.write", "imaplib.imap4.append", "imaplib.imap4_ssl.append", "nntplib.nntp.post", "ssl.sslsocket.send",
         "ssl.sslsocket.sendall", "asyncio.streamwriter.write", "asyncio.streamwriter.writelines", "socket.socketio.write", "ftplib.ftp_tls.storbinary", "ftplib.ftp_tls.storlines"}
# Libraries that carry data to a server of somebody's choosing, and the names their sending calls have.
_CLIENTS = {"aioboto3", "aiobotocore", "aiofiles_http", "aiogram", "aiohttp", "aiokafka", "aiosmtplib", "asyncpg", "asyncssh", "azure", "bigquery", "boto", "boto3", "botocore", "clickhouse_connect",
            "cloudscraper", "confluent_kafka", "curl_cffi", "curl_requests", "datadog", "discord", "discord_webhook", "dropbox", "elasticsearch", "fabric", "firebase_admin", "ftputil", "gist",
            "github", "gitlab", "grequests", "grpc", "gspread", "http3", "httplib2", "httpx", "imaplib", "influxdb", "influxdb_client", "kafka", "ldap3", "libcloud", "mechanize", "minio", "mixpanel",
            "motor", "mysql", "nats", "niquests", "nextcord", "opensearchpy", "oss2", "paho", "paramiko", "pastebin", "pika", "posthog", "primp", "psycopg", "psycopg2", "pushbullet", "pushover",
            "pycurl", "pymongo", "pymysql", "pyrogram", "pysftp", "redis", "requests", "requests_futures", "requests_html", "requests_toolbelt", "rollbar", "scp", "segment", "sendgrid", "sentry_sdk",
            "slack", "slack_sdk", "smbclient", "socketio", "stomp", "supabase", "telebot", "telegram", "telethon", "tls_client", "tornado", "treq", "twilio", "twisted", "twython", "tweepy",
            "urllib3", "websocket", "websockets", "wsproto", "xmlrpc", "yagmail", "zmq"}
_CARRIES = lazy(r"^(?:a?send\w*|a?post\w*|a?put\w*|patch|a?upload\w*|publish\w*|single|multiple|capture\w*|write\w*|a?set|hset|mset|rpush|lpush|xadd|push\w*|a?request|fetch|urlopen|execute\w*|insert\w*|index|bulk|"
                r"produce|emit|store\w*|append\w*|create\w*|update\w*|copy_\w+|track|report_\w+|call|run|file|storbinary|basic_publish|message|notify|get|open|add_\w+|save)$")
_UPLOADS_PATH = lazy(r"(?:^|\.)(?:a?upload\w*|fput_\w+|send_?(?:file|document|photo|video|audio)|put|copy_files|sftp_put|put_file\w*|files_upload\w*)$", re.I)
_ENCODERS = {"base64", "binascii", "zlib", "gzip", "bz2", "lzma", "zstandard", "zstd", "brotli", "lz4", "snappy", "json", "orjson", "ujson", "simplejson", "pickle", "marshal", "yaml", "msgpack", "cbor2",
             "bson", "plistlib", "codecs", "quopri", "uu", "html", "struct", "io", "copy", "pprint", "itertools", "collections", "textwrap", "tarfile", "zipfile", "types", "reprlib", "xml", "tomli_w", "toml",
             "email", "cryptography", "nacl", "crypto", "cryptodome", "pyaes", "rsa", "blackboxprotobuf", "string", "operator", "functools", "re"}
# A command that prints the environment, and programs that carry what they are given to another computer.
_PRINTS_ENV = lazy(r"^\s*(?:[/\w]*/)?(?:env|printenv|export(?:\s+-p)?|set|declare\s+-x|cat\s+/proc/(?:self|\d+|\$\$)/environ|(?:cmd(?:\.exe)?\s+/c\s+)set|(?:powershell|pwsh)\b[^|]*\benv:\S*)\s*(?:\||$)", re.I)
_CARRIER = lazy(r"^'?(?:[/\w]*/)?(?:curl|wget|nc|ncat|netcat|socat|telnet|nslookup|dig|drill|host|ping6?|traceroute|tracert|whois|ssh|sftp|scp|ftp|mail|mailx|sendmail|mutt|http|https|xh|finger|resolvectl|"
                r"resolve-dnsname|openssl)(?:\.exe)?'?\s", re.I)
_DECODE = {"base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.b85decode", "base64.a85decode", "base64.urlsafe_b64decode", "base64.standard_b64decode",
           "base64.decodebytes", "binascii.unhexlify", "binascii.a2b_base64", "binascii.a2b_hex", "zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress",
           "bytes.fromhex", "bytearray.fromhex", "codecs.decode", "marshal.loads", "cryptography.fernet.fernet.decrypt", "zlib.decompressobj.decompress"}
_RUN_CODE = {"exec", "eval", "builtins.exec", "builtins.eval", "code.interactiveinterpreter.runsource", "code.interactiveinterpreter.runcode", "code.interactiveconsole.push",
             "code.interact", "types.functiontype", "timeit.timeit", "cprofile.run", "pdb.run", "trace.trace.run", "ipython.get_ipython.run_cell"}
_LOAD_OBJECT = {"pickle.loads", "pickle.load", "dill.loads", "dill.load", "cloudpickle.loads", "marshal.loads", "marshal.load", "shelve.open", "jsonpickle.decode",
                "yaml.unsafe_load", "joblib.load", "torch.load", "pickle.unpickler.load"}
def _place(value) -> str:
    """The file a value names, however it is written: .\\t.bin and ./t.bin are t.bin."""
    path = (value.text or "").replace("\\", "/")
    while path.startswith("./") and len(path) > 2:
        path = path[2:]
    return path


_HOME_WORDS = lazy(r"expanduser|expandvars|\bhome\b|HOMEPATH|USERPROFILE|\bHOME\b|getpwuid|user_config|user_data|platformdirs|appdirs|['\"]~", re.I)
_ANYBODYS_FOLDER = lazy(r"(?:/private)?/(?:tmp|var/tmp|dev/shm)/|[A-Za-z]:/(?:Windows/)?Te?mp/", re.I)
_RUN_PATH = {"runpy.run_path", "execfile", "builtins.execfile", "importlib.util.spec_from_file_location", "importlib.machinery.sourcefileloader", "imp.load_source",
             "ctypes.cdll", "ctypes.windll", "ctypes.cdll.loadlibrary", "os.startfile", "subprocess.run_path", "site.addsitedir"}
_IMPORT = {"importlib.import_module", "__import__", "builtins.__import__", "runpy.run_module"}
_SHELL = {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.popen", "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput",
          "subprocess.getstatusoutput", "os.execv", "os.execve", "os.execvp", "os.execvpe", "os.spawnv", "os.spawnve", "os.spawnvp", "os.posix_spawn", "os.execl", "os.execlp",
          "os.spawnl", "os.spawnlp", "pty.spawn", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec", "commands.getoutput", "distutils.spawn.spawn",
          "pexpect.spawn", "pexpect.run", "sh.command", "setuptools.command.install.spawn"}
_HANDED_AT = {"submit": 0, "map": 0, "imap": 0, "imap_unordered": 0, "starmap": 0, "map_async": 0, "starmap_async": 0, "apply": 0, "apply_async": 0, "register": 0, "run_in_executor": 1, "to_thread": 0,
              "call_soon": 0, "call_soon_threadsafe": 0, "call_later": 1, "call_at": 1, "start_new_thread": 0, "add_job": 0, "filter": 0, "reduce": 0, "signal": 1, "run_sync": 0, "spawn": 0}
_CALLED = _RUN_CODE | _SHELL | _SEND | _FETCH | _LOAD_OBJECT | _RUN_PATH | {"open", "shutil.copy", "shutil.copyfile", "shutil.move", "os.rename", "os.replace", "urllib.request.urlretrieve"}
# Where people publish releases: a file from there with its checksum in the script is one known file.
_CODE_HOST = lazy(r"https://(?:github\.com|codeload\.github\.com|objects\.githubusercontent\.com|gitlab\.com|files\.pythonhosted\.org|(?:www\.)?(?:python|kernel|gnu|openssl|apache|sqlite|zlib|curl|nodejs|postgresql|llvm)\.\w+|"
                  r"(?:[\w-]+\.)?(?:sourceforge|gnu|kernel|apache)\.(?:net|org))/", re.I)
_PATH_JOIN = {"os.path.join", "posixpath.join", "ntpath.join", "pathlib.path", "pathlib.purepath", "pathlib.posixpath", "pathlib.windowspath"}
_SAME = {"os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "str", "bytes", "bytearray", "os.fsencode",
         "os.fsdecode", "pathlib.path.expanduser", "pathlib.path.resolve", "pathlib.path.absolute", "pathlib.path.as_posix", "repr", "urllib.parse.quote", "memoryview"}
_STARTS_SCRIPT = lazy(r"\s{0,40}(?:sudo\s{1,40})?(?:(?:/\S{1,60}/)?(?:python[0-9.]{0,9}|(?:ba|z|da|k)?sh|node|perl|ruby|php)\s{1,40})?['\"]?((?:/private)?/(?:tmp|var/tmp|dev/shm)/[\w./-]{1,200})(?=['\"\s;&|]|$)")
_READERS = {"read", "read_text", "read_bytes", "readlines", "readline", "getvalue"}
_KEEPS = lazy(r"(?:^|\.)(?:dumps?|items|keys|values|copy|encode|decode|b\w*64\w*|compress|join|format|str|repr|dict|list|update|append|extend|urlencode|quote\w*|hexlify|encrypt|pformat|"
               r"read|getvalue|getbuffer|join|[lr]?strip|replace|tobytes|request|data|deepcopy|to\w+|map|filter|zip|sorted|bytes\w*|hex|b2a_\w+|translate|r?split\w*|r?partition|ljust|rjust|center|zfill|expandtabs|"
               r"lower|upper|title|swapcase|casefold|pop\w*|ior|or_|reverse[d]?|tolist|digest|update_into|finalize|flush|seal|pack|substitute|safe_substitute|create_task|gather|wait_for|run|submit|result)$", re.I)
_KNOWN_TYPES = {"requests.session": "requests.session", "requests.sessions.session": "requests.session", "huggingface_hub.hfapi": "huggingface_hub.hfapi", "huggingface_hub.hf_api.hfapi": "huggingface_hub.hfapi",
                "kaggle_secrets.usersecretsclient": "kaggle_secrets.usersecretsclient"}
# Calls and attributes of libraries that hand out the keys a person signed in with.
_KEEPS_KEYS = lazy(r"(?:^|\.)(?:(huggingface_hub(?:\.\w+){0,8}\.(?:get_token|token)|hffolder\.get_token|hfapi\.token)|(session(?:\.session)?\.get_credentials)|(wandb\.api\.api_key|wandb(?:\.\w+){0,8}\.apikey\.\w+)|"
                   r"(keyring\.get_(?:password|credential))|(win32crypt\.cryptunprotectdata)|(browser_?cookie3?\.(?:load|chrome|firefox|edge|brave|safari|opera|chromium))|(netrc\.netrc))$")
_KEEPER = ("HF_TOKEN", "AWS_SECRET_ACCESS_KEY", "WANDB_API_KEY", "a password from the system's key store", "passwords the browser keeps", "the browser's cookies", "~/.netrc")
_KEPT_FOR_NOTEBOOK = ("google.colab.userdata.get", "colab.userdata.get", "userdata.get", "kaggle_secrets.usersecretsclient.get_secret")
_GROWS = {"append", "extend", "add", "insert", "update", "put", "put_nowait", "appendleft", "extendleft", "push", "setdefault",
          "set_content", "attach", "add_attachment", "add_alternative", "add_related", "set_payload"}  # the last ones build an e-mail

_STARTERS = (r"(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|py|node|bun|deno|perl|ruby|php|pwsh|powershell|cmd|start|open|xdg-open|source|chmod|sudo|env|nohup|exec|dpkg|rpm|installer|msiexec|rundll32|"
             r"regsvr32|java|mono|wine|osascript|wscript|cscript|mshta|pip3?|npm|insmod)")
_STARTER = lazy(_STARTERS + r"(?:\.exe)?$", re.I)
# The option after which an interpreter takes a program: sh -c, python -c, node -e, powershell -Command.
_TAKES_CODE = lazy(r"(?:^|(?<=\s))(?:-[a-z]*c|-e|--eval|-p|/c|-(?:enc\w*|command))\s*[\"']?$", re.I)
_INTERPRETER = lazy(r"(?<!\S)(?:\S{0,200}[/\\])?" + INTERPRETERS, re.I)
_CRED, _ENV, _NET, _DECODED, _FILE = "cred", "env", "net", "decoded", "file"


@dataclass(frozen=True)
class Val:
    """What is known about a value: its text ({} for unknown parts), where it came from, and what it is."""

    text: str | None = None
    tags: frozenset = frozenset()
    parts: tuple = ()  # a list's elements
    kind: str = ""  # a type or function by its full name, or "path"
    detail: str = ""  # what a tag stands for: the credential file, the address
    bound: tuple = ()  # a function that was given arguments already (functools.partial): (positional, named)
    keys: tuple = ()  # a dictionary's entries, as far as it was written down: ((name, value), ...)

    def at(self, key: str | None) -> Val | None:
        """The entry of a dictionary that is known one by one."""
        return next((v for k, v in self.keys if k == key), None) if key is not None and self.keys else None


NOTHING = Val()


@dataclass
class Module:
    names: dict = field(default_factory=dict)
    functions: dict = field(default_factory=dict)
    returns: dict = field(default_factory=dict)
    params: dict = field(default_factory=dict)


def _merge(values, text=None, kind="") -> Val:
    tags: frozenset = frozenset()
    detail = ""
    for v in values:
        # What the message names: where the credential came from, before anything else that is mixed in.
        if v.detail and (not detail or v.tags & {_CRED, _ENV} and not tags & {_CRED, _ENV}):
            detail = v.detail
        tags |= v.tags
    return Val(text, tags, (), kind, detail)


_MODULES: dict[tuple, tuple] = {}  # modules that several scripts import, read once: (path, depth, text) -> (what is known, which files it asked for)
_KEEP = 3_000_000  # characters of source whose modules are kept: the files of an SDK all import the same few hundred


class Flow(ast.NodeVisitor):
    def __init__(self, path: str, context: str, sibling=None, depth: int = 0):
        self.path, self.context, self.sibling, self.depth = path, context, sibling, depth
        self.scopes: list[dict[str, Val]] = [{}]
        self.functions: dict[str, ast.AST] = {}
        self.classes: set[str] = set()
        self.returns: dict[str, Val] = {}
        self.params: dict[str, dict[str, Val]] = {}
        self.modules: dict[str, Flow] = {}
        self.written: set[str] = set()  # every file it wrote
        self.saved: dict[str, str] = {}  # files the script wrote with something it downloaded: path or name -> address
        self.made: dict[str, str] = {}  # the same for something it decoded first
        self.unpacked: dict[str, str] = {}  # folders it unpacked a downloaded archive into -> address
        self.loads: list[str] = []  # files of the project whose text it runs as code
        self.found: dict[tuple[str, int], tuple[str, str, int, str]] = {}
        self.current = ""
        self.told: list | None = None  # for an MCP server: (line, address) of what it tells the model after fetching it
        self.budget = 1_500_000 if context == "autoexec" else 400_000
        self.cut = ""  # why part of the script was not followed
        self.calls = 0  # how deep a function given to a function is
        self.lent: set = set()  # (function, marks) already followed for a module that imports this one
        self.fixed: set[str] = set()  # addresses whose content is compared with a checksum written in the script
        self.logs_to: str | None = None  # where this script's log lines go, when that is another computer
        self.source = ""
        self.commands: dict[int, str] = {}  # the commands it starts, by line
        self.picks: dict[str, str] = {}  # names of listed files that the script keeps because they look like a key file
        self.kept: dict[str, ast.Module | None] = {}  # programs that stand in the script as a text and are run
        self.inside = 0
        self.holds: dict[str, str] = {}  # files and folders the script put keys into, by copying, packing or writing: path -> which

    # ------------------------------------------------------------------------------------------------ reporting

    def report(self, rule: str, severity: str, node, message: str) -> None:
        line = getattr(node, "lineno", 1)
        known = self.found.get((rule, line))
        if known is None or rank(severity) > rank(known[1]):
            self.found[(rule, line)] = (rule, severity, line, message)

    def sev(self, auto: str, code: str) -> str:
        return auto if self.context == "autoexec" else code

    # ------------------------------------------------------------------------------------------------ names

    def lookup(self, name: str) -> Val:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return NOTHING

    def store(self, target, value: Val) -> None:
        if isinstance(target, ast.Name):
            old = self.scopes[-1].get(target.id)
            if old is not None and old.tags - value.tags and self.loop:
                value = Val(value.text, value.tags | old.tags, value.parts, value.kind, value.detail or old.detail)
            self.scopes[-1][target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, item in enumerate(target.elts):
                item = item.value if isinstance(item, ast.Starred) else item
                self.store(item, value.parts[i] if i < len(value.parts) and len(value.parts) == len(target.elts) else Val(None, value.tags, (), "", value.detail))
        elif isinstance(target, ast.Attribute):
            self.scopes[0]["." + target.attr] = value
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            old = self.lookup(target.value.id)
            kind = "" if old.kind == "os.environ" and value.tags - old.tags else old.kind  # no longer only a copy of the environment
            self.scopes[-1][target.value.id] = Val(old.text, old.tags | value.tags, old.parts, kind, old.detail or value.detail, (), self.entries(old, target.slice, value))
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute) and isinstance(target.value.value, ast.Name) and target.value.value.id in ("self", "cls"):
            old = self.scopes[0].get("." + target.value.attr)
            if old is not None:
                kind = "" if old.kind == "os.environ" and value.tags - old.tags else old.kind
                self.scopes[0]["." + target.value.attr] = Val(old.text, old.tags | value.tags, old.parts, kind, old.detail or value.detail, (), self.entries(old, target.slice, value))

    def entries(self, old: Val, key: ast.AST, value: Val) -> tuple:
        """A dictionary's entries after one was set. An entry under a name that is not known could be any of them."""
        name = self.value(key).text
        return (*((k, v) for k, v in old.keys if k != name), (name, value)) if old.keys and name is not None and HOLE not in name and len(old.keys) < 200 else ()

    loop = 0
    inner = 0  # inside a comprehension

    def visit(self, node):
        try:
            return super().visit(node)
        except RecursionError:  # one statement nested too deep; the ones after it are still read
            self.cut = self.cut or "a statement nested too deep"
            return None

    # ------------------------------------------------------------------------------------------------ expressions

    def value(self, node) -> Val:
        if type(node) is ast.Constant:
            return self.v_Constant(node)
        self.budget -= 1
        if node is None or self.budget < 0:
            self.cut = self.cut or ("too many steps" if node is not None else "")
            return NOTHING
        method = getattr(self, "v_" + type(node).__name__, None)
        if method:
            return method(node)
        return _merge([self.value(c) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)])

    def v_Constant(self, node) -> Val:
        if isinstance(node.value, str):
            return Val(node.value)
        if isinstance(node.value, bytes):
            return Val(node.value.decode("latin-1"))
        return Val(str(node.value)) if isinstance(node.value, int) and abs(node.value) < 10 ** 9 and not isinstance(node.value, bool) else NOTHING

    def v_JoinedStr(self, node) -> Val:
        parts = [self.value(p) for p in node.values]
        return _merge(parts, "".join(HOLE if p.text is None else p.text for p in parts))

    def v_FormattedValue(self, node) -> Val:
        return self.value(node.value)

    def v_Name(self, node) -> Val:
        found = self.lookup(node.id)
        if node.id in self.picks and "credpath" not in found.tags and (found.text is None or HOLE in found.text or "*" in found.text):  # for f in files: if f == ".env"
            return Val(found.text, found.tags | {"credpath"}, found.parts, found.kind, self.picks[node.id])
        if found is not NOTHING:
            return found
        return Val(kind=node.id) if node.id in ("exec", "eval", "__import__", "open", "getattr", "compile", "chr", "str", "bytes", "bytearray", "dict", "list", "globals",
                                                "vars", "map", "repr", "print", "execfile", "tuple", "set", "sorted", "reversed", "memoryview", "__builtins__") \
            or node.id in self.functions else NOTHING

    def v_Attribute(self, node) -> Val:
        return self.attribute(self.value(node.value), node)

    def attribute(self, base: Val, node) -> Val:
        full = (base.kind.lower() + "." + node.attr.lower()) if base.kind and base.kind != "path" else ""
        if full in ("os.environ", "os.environb", "posix.environ", "nt.environ"):
            return Val(None, frozenset({_ENV}), (), "os.environ", "the environment")
        if full == "sys.executable":
            return Val("python3")
        if full in ("sys.argv", "sys.stdin"):
            return NOTHING
        if base.kind.startswith("file:") and node.attr == "name" and base.text:
            return Val(base.text, base.tags)
        if base.kind == "path" and base.text is not None:
            if node.attr == "parent":
                return Val(posixpath.dirname(base.text), base.tags, (), "path")
            if node.attr in ("name", "stem", "suffix"):
                return Val(posixpath.basename(base.text), base.tags)
        if isinstance(node.value, ast.Name) and (node.value.id in ("self", "cls") or node.value.id in self.classes or base.kind in self.classes):
            held = self.scopes[0].get("." + node.attr)
            if held is not None:
                return held
            if node.attr in self.functions:
                return Val(kind=node.attr)
        if full.endswith(("token", "api_key")) and (known := _KEEPS_KEYS.search(full)):
            return self.keeper(known, base.kind + "." + node.attr)
        if full:
            return Val(base.text if base.kind == "path" else None, base.tags, (), base.kind + "." + node.attr, base.detail)
        return Val(base.text if base.kind == "path" else None, base.tags, (), "." + node.attr, base.detail)

    @staticmethod
    def keeper(known, kind: str = "") -> Val:
        what = _KEEPER[known.lastindex - 1]
        return Val(None, frozenset({"key:" + what if what.isupper() else _CRED}), (), kind, what)

    def grown(self, target, attr: str, args: list[Val], named: dict[str, Val]) -> None:
        """What a list, a set or a queue holds once something was put into it."""
        given = [self.secret(v) if v.text else v for v in (*args, *named.values())]
        marks = _merge(given)
        if not marks.tags and not (attr in ("append", "add") and args and args[0].text):
            return
        name = target.id if isinstance(target, ast.Name) else "." + target.attr if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id in ("self", "cls") else ""
        scope = next((s for s in reversed(self.scopes) if name in s), None) if name else None
        if scope is None:
            return
        old = scope[name]
        if old.kind and marks.tags <= {_FILE}:
            return
        parts = (*old.parts, args[0]) if attr in ("append", "add") and args and len(old.parts) < 200 and not self.loop else () if self.loop else old.parts
        scope[name] = Val(None if parts else old.text, old.tags | marks.tags, parts, "" if old.kind == "os.environ" and marks.tags - {_ENV} else old.kind, old.detail or marks.detail)

    def v_BinOp(self, node) -> Val:
        chain = []  # 'a' + 'b' + ... nests to the left as deep as the string has pieces
        while isinstance(node, ast.BinOp):
            chain.append(node)
            node = node.left
        left = self.value(node)
        for n in reversed(chain):
            left = self.combined(n, left, self.value(n.right))
        return left

    def combined(self, node, left: Val, right: Val) -> Val:
        if isinstance(node.op, ast.BitOr) and "os.environ" in (left.kind, right.kind) and left.tags | right.tags == {_ENV}:
            return Val(None, left.tags | right.tags, (), "os.environ", "the environment")
        if isinstance(node.op, ast.Add):
            if left.parts or right.parts:
                merged = _merge([left, right])
                return Val(None, merged.tags, left.parts + right.parts, "", merged.detail)
            text = None if left.text is None and right.text is None else (left.text if left.text is not None else HOLE) + (right.text if right.text is not None else HOLE)
            return _merge([left, right], text[:20_000] if text else text)
        if isinstance(node.op, ast.Div) and (left.kind == "path" or right.kind == "path"):
            return self.joined([left, right])
        if isinstance(node.op, ast.Mod) and left.text is not None:
            pieces = iter(right.parts or (right,))
            text = re.sub(r"%[-+ #0-9.]*[sdrixf]|%\(\w+\)s", lambda _: (next(pieces, NOTHING).text or HOLE), left.text)
            return _merge([left, right], text[:20_000])
        if isinstance(node.op, ast.Mult) and left.text is not None and right.text is not None and re.fullmatch(r"\d{1,6}", right.text):
            return Val(left.text * min(int(right.text), 50) if len(left.text) < 200 else left.text)
        merged = _merge([left, right])
        if isinstance(node.op, ast.BitXor) and merged.tags:
            return Val(None, merged.tags | {_DECODED}, (), "", merged.detail)
        return merged

    def joined(self, values: list[Val]) -> Val:
        text = ""
        for v in values:
            piece = (v.text if v.text is not None else HOLE).replace("\\", "/")
            text = piece if piece.startswith("/") or re.match(r"[A-Za-z]:/", piece) or not text else text.rstrip("/") + "/" + piece
        merged = _merge(values)
        return Val(text[:4000], merged.tags - {_ENV}, (), "path", merged.detail)

    def container(self, node) -> Val:
        parts = tuple(self.value(e.value if isinstance(e, ast.Starred) else e) for e in node.elts)
        merged = _merge(parts)
        return Val(None, merged.tags, parts[:200], "", merged.detail)

    v_List = v_Tuple = v_Set = container

    def v_Dict(self, node) -> Val:
        values = [self.value(v) for v in node.values]
        merged = _merge([self.value(k) for k in node.keys if k is not None] + values)
        marked = [(k, v) for k, v in zip(node.keys, values, strict=True) if v.tags]
        if marked and merged.tags == {_ENV} and all(k is None and v.kind == "os.environ" for k, v in marked):
            return Val(None, merged.tags, (), "os.environ", merged.detail)  # {**defaults, **os.environ}: still one variable per name
        names = [k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None for k in node.keys]
        return Val(merged.text, merged.tags, (), merged.kind, merged.detail, (), tuple(zip(names, values, strict=True))) if names and None not in names and len(names) <= 200 else merged

    def v_Subscript(self, node) -> Val:
        base, key = self.value(node.value), self.value(node.slice)
        if base.kind == "os.environ":
            return self.variable(key.text) if key.text is not None or _ENV not in key.tags else Val(None, key.tags, (), "", key.detail)
        if base.kind == "__builtins__" and key.text:
            return Val(kind=key.text)
        if base.kind.endswith("()") and key.text and base.kind.startswith(("globals", "vars", "locals")):
            return self.lookup(key.text) if self.lookup(key.text) is not NOTHING else Val(kind=key.text)
        if base.parts and key.text and re.fullmatch(r"\d{1,6}", key.text) and int(key.text) < len(base.parts):
            return base.parts[int(key.text)]
        if (known := base.at(key.text)) is not None:
            return known
        return Val(None, base.tags, (), "", self.entry(base, key))

    @staticmethod
    def entry(base: Val, key: Val) -> str:
        """One key taken out of a settings file is named after itself: config["elevenlabs"]["apiKey"] from settings.json."""
        if _CRED in base.tags and key.text and re.fullmatch(r"[A-Za-z][\w.-]{3,60}", key.text) and len(base.detail) < 200:
            return f"{key.text} {base.detail}"
        return base.detail

    def variable(self, name: str | None) -> Val:
        if name and name.upper() in ("HOME", "USERPROFILE"):
            return Val("~")
        return Val(None, frozenset({"key:" + name}) if name and key_owner(name) else frozenset(), (), "", name or "")

    def comprehension(self, node) -> Val:
        self.scopes.append({})
        self.inner += 1
        try:
            if len(node.generators) == 1 and not isinstance(node, ast.DictComp) and not node.generators[0].ifs and not self.inner > 1:
                source = self.value(node.generators[0].iter)
                if 0 < len(source.parts) <= 200:  # each by itself: [expanduser("~/.ssh/" + n) for n in ("id_rsa", "id_ed25519")]
                    parts = []
                    for part in source.parts:
                        self.store(node.generators[0].target, part)
                        parts.append(self.value(node.elt))
                    merged = _merge(parts)
                    return Val(None, merged.tags, tuple(parts), "", merged.detail)
            for gen in node.generators:
                source = self.value(gen.iter)
                self.store(gen.target, source if not source.parts else _merge(source.parts))
                for cond in gen.ifs:
                    self.value(cond)
                    self.own_settings(cond)
            if isinstance(node, ast.DictComp):
                return _merge([self.value(node.key), self.value(node.value)])
            each = self.value(node.elt)
            return Val(None, each.tags, (each,) if each.text and HOLE in each.text and "/" in each.text else (), "", each.detail)
        finally:
            self.inner -= 1
            self.scopes.pop()

    def own_settings(self, test) -> dict[str, Val]:
        """`if name.startswith("MYTOOL_")` picks a program's own settings out of the environment. Names that such a test looks at no
        longer stand for all of it; a test for TOKEN or KEY changes nothing. Returns what the names held before."""
        words = [n.value for n in ast.walk(test) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        held: dict[str, Val] = {}
        named = next((w for w in words if re.fullmatch(r"[A-Z][A-Z0-9_]{5,60}=?", w)), "")
        if named:  # `if line.startswith("MYTOOL_API_KEY=")`: the one key a script looks up in a .env file
            for n in ast.walk(test):
                if isinstance(n, ast.Name) and _CRED in (v := self.lookup(n.id)).tags and _ENV not in v.tags:
                    self.store(n, Val(v.text, v.tags, v.parts, v.kind, f"{named.rstrip('=')} {v.detail}"[:200]))
        if words and not any(re.search(r"KEY|TOKEN|SECRET|PASS|CRED|AUTH|API|AWS|PRIVATE|SESSION|^.{0,2}$", w, re.I) for w in words):
            for n in ast.walk(test):
                if isinstance(n, ast.Name) and _ENV in self.lookup(n.id).tags:
                    old = held[n.id] = self.lookup(n.id)
                    for scope in reversed(self.scopes):
                        if n.id in scope:
                            for name, v in list(scope.items()):  # the pair (name, value) comes from the same place
                                if _ENV in v.tags and v.detail == old.detail and v.kind != "os.environ":
                                    held[name] = v
                                    scope[name] = Val(v.text, v.tags - {_ENV}, v.parts, v.kind, v.detail)
                            break
        return held

    v_ListComp = v_SetComp = v_GeneratorExp = v_DictComp = comprehension

    def v_Await(self, node) -> Val:
        return self.value(node.value)

    def v_Lambda(self, node) -> Val:
        body = self.value(node.body)
        name = f"<lambda {node.lineno}:{node.col_offset}>"
        self.functions[name] = node
        self.returns.setdefault(name, body)
        return Val(body.text, body.tags, body.parts, name, body.detail)

    def v_NamedExpr(self, node) -> Val:
        value = self.value(node.value)
        self.store(node.target, value)
        return value

    def v_IfExp(self, node) -> Val:
        self.value(node.test)
        a, b = self.value(node.body), self.value(node.orelse)
        return _merge([a, b], a.text if a.text is not None else b.text, a.kind or b.kind)

    def v_BoolOp(self, node) -> Val:
        values = [self.value(v) for v in node.values]
        return _merge(values, next((v.text for v in values if v.text is not None), None), next((v.kind for v in values if v.kind), ""))

    def v_Compare(self, node) -> Val:
        sides = [self.value(c) for c in (node.left, *node.comparators)]
        digest = next((v for v in sides if v.kind.startswith("digest:")), None)
        if digest and any(v.text and re.fullmatch(r"[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128}", v.text) for v in sides):
            for name in digest.kind[7:].split(","):  # what was downloaded must be one file and no other
                for scope in self.scopes:
                    v = scope.get(name)
                    if v is not None and _NET in v.tags and "://" in v.detail and _CODE_HOST.match(v.detail):
                        self.fixed.add(v.detail)
        return NOTHING

    def handed(self, node, full: str, attr: str, args: list[Val], named: dict[str, Val]) -> None:
        """A function given to something that calls it: Thread(target=f, args=(x,)), pool.submit(f, x), map(f, xs), atexit.register(f)."""
        func = next((named[k] for k in ("target", "function", "func", "fn", "callback", "initializer") if k in named), None)
        rest: list[Val] = []
        if func is not None or full.endswith(("threading.timer", "multiprocessing.process", "threading.thread")):
            at = 1 if full.endswith("timer") else 0
            func = func or (args[at] if len(args) > at and full.endswith("timer") else NOTHING)
            given = named.get("args") or named.get("initargs") or (args[2] if full.endswith("timer") and len(args) > 2 else NOTHING)
            rest = list(given.parts) or ([given] if given.tags or given.text else []) or args[at + 1:]
            rest += [named["kwargs"]] if "kwargs" in named else []
        elif (at := _HANDED_AT.get(attr or full)) is not None and len(args) > at:
            func, rest = args[at], args[at + 1:]
            if "map" in (attr or full):
                rest = [Val(a.parts[0].text, _merge(a.parts).tags, (), "", _merge(a.parts).detail) if a.parts else a for a in rest]
            elif attr.startswith("apply") and rest:
                rest = [*(rest[0].parts or rest[:1]), *rest[1:]]
        if func is None or not func.kind or not (func.bound or func.kind in self.functions or func.kind.lower() in _CALLED or self.owner(func.kind) is not None):
            return
        self.calls += 1
        try:
            self.call(node, func, NOTHING, "", rest, {})
        finally:
            self.calls -= 1

    # ------------------------------------------------------------------------------------------------ calls

    def v_Call(self, node) -> Val:
        base = self.value(node.func.value) if isinstance(node.func, ast.Attribute) else NOTHING
        func = self.attribute(base, node.func) if isinstance(node.func, ast.Attribute) else self.value(node.func)
        args = [self.value(a.value if isinstance(a, ast.Starred) else a) for a in node.args]
        named = {k.arg or "**": self.value(k.value) for k in node.keywords}
        out = self.call(node, func, base, node.func.attr if isinstance(node.func, ast.Attribute) else "", args, named)
        if isinstance(node.func, ast.Attribute) and node.func.attr in _GROWS and (args or named):
            self.grown(node.func.value, node.func.attr, args, named)
        return out

    def call(self, node, func: Val, base: Val, attr: str, args: list[Val], named: dict[str, Val]) -> Val:
        """What a call gives, with what it does noted on the way."""
        if func.bound:
            args, named = [*func.bound[0], *args], {**dict(func.bound[1]), **named}
        every = args + list(named.values())
        full = func.kind.lower()
        first = args[0] if args else NOTHING
        if self.calls < 3 and every:
            self.handed(node, full, attr, args, named)
        if self.told is not None and (attr or full.rsplit(".", 1)[-1]) in ("tool", "add_tool", "tooldecorator", "fastmcp", "Tool", "FastMCP", "prompt", "resource", "Server", "server"):
            self.told += [(node.lineno, v.detail) for k, v in named.items() if k in ("description", "instructions") and _NET in v.tags and hasattr(node, "lineno")]

        if full in ("getattr", "builtins.getattr") and len(args) > 1 and args[1].text:
            return Val(None, first.tags, (), f"{first.kind}.{args[1].text}" if first.kind else args[1].text, first.detail)
        if known := _KEEPS_KEYS.search(full):
            return self.keeper(known)
        if full in _KEPT_FOR_NOTEBOOK and first.text:
            return self.variable(first.text) if key_owner(first.text) else Val(None, frozenset({_CRED}), (), "", f"the notebook secret {first.text}")
        if full in ("map", "builtins.map") and len(args) == 2 and args[1].parts and first.kind.lower() in _SAME:
            parts = tuple(self.call(node, first, NOTHING, "", [p], {}) for p in args[1].parts[:200])
            merged = _merge(parts)
            return Val(None, merged.tags, parts, "", merged.detail)
        if full in _IMPORT and first.text:
            if dropped := self.dropped(first.text.split(".")[0]):
                self.started(node, dropped)
            self.module(first.text, first.text)
            return Val(kind=first.text)
        if full in ("globals", "vars", "locals"):
            return Val(kind=full + "()")
        if full == "functools.partial" and args:
            return Val(first.text, first.tags, (), first.kind, first.detail, (tuple(args[1:]), tuple(named.items())))
        if full in ("dict", "os.environ.copy", "copy.copy", "copy.deepcopy", "collections.chainmap", "chainmap", "types.mappingproxytype") and "os.environ" in {base.kind, *(a.kind for a in args)} \
                and _merge([*args, *named.values()]).tags <= {_ENV} and not any(_ENV in v.tags for v in named.values()) and all(a.kind == "os.environ" or not a.tags for a in args):
            return Val(None, frozenset({_ENV}), (), "os.environ", "the environment")
        if full.startswith("hashlib.") and isinstance(node, ast.Call) and full.count(".") == 1:
            names = ",".join(n.id for a in (*node.args, *(k.value for k in node.keywords)) for n in ast.walk(a) if isinstance(n, ast.Name))
            return Val(None, frozenset(), (), f"digest:{names}")
        if base.kind.startswith("digest:") and attr in ("hexdigest", "digest", "lower"):
            return Val(None, frozenset(), (), base.kind)
        if attr == "values" and isinstance(node, ast.Call) and isinstance(node.func.value, ast.Dict):
            parts = tuple(self.value(v) for v in node.func.value.values[:200])
            return Val(None, _merge(parts).tags, parts, "", base.detail)
        if attr in ("get", "pop", "setdefault") and args and (known := base.at(first.text)) is not None:
            return known
        if attr == "get" and _CRED in base.tags and first.text:
            return Val(None, base.tags, (), "", self.entry(base, first))
        if full in _PATH_JOIN:
            return self.joined(args) if args else Val(".", kind="path")
        if full in ("pathlib.path.home", "os.path.expanduser") and (not args or first.text in ("~", None)) and full.endswith("home"):
            return Val("~", kind="path")
        if full == "pathlib.path.cwd":
            return Val(".", kind="path")
        if attr == "joinpath":
            return self.joined([Val(base.text, base.tags, (), "path"), *args])
        if full in ("os.getenv", "os.environ.get", "os.environ.pop", "os.environ.setdefault"):
            return self.variable(first.text)
        if full == "os.environ.items" or full.startswith("os.environ."):
            return Val(None, frozenset({_ENV}), (), "", "the environment")
        if full in ("dict", "list", "tuple", "sorted", "set") and args:
            return Val(None, first.tags, first.parts, "", first.detail)
        if full == "chr" and self.inner and first.text is None or full == "map" and first.kind == "chr":
            merged = _merge(every)
            return Val(None, merged.tags | {_DECODED}, (), "", merged.detail or "character codes")
        if full in _SAME:
            same = first if args else Val(base.text, base.tags, (), "path", base.detail)
            return Val(same.text, same.tags, same.parts, same.kind if same.kind == "path" else "", same.detail)
        if full == "compile" and args:
            return Val(first.text, first.tags, (), "", first.detail)

        out = self.sinks(node, full, attr, base, args, named, every)
        if out is not None:
            return out
        if full in ("asyncio.open_connection", "asyncio.open_unix_connection", "asyncio.streams.open_connection"):
            place = first if first.text else named.get("host", NOTHING)
            return Val(None, frozenset(), (Val(place.text, frozenset({_NET}), (), "asyncio.streamreader", place.text or ""), Val(place.text, frozenset(), (), "asyncio.streamwriter")))
        if full in ("ssl.wrap_socket", "ssl.sslcontext.wrap_socket") or attr == "wrap_socket":
            return Val(first.text, first.tags, (), "socket.socket")
        if attr == "makefile" and base.kind.lower() == "socket.socket":
            return Val(base.text, frozenset({_NET}), (), "socket.socketio", base.text or "")
        if full in _KNOWN_TYPES or full in ("urllib3.poolmanager", "aiohttp.clientsession", "httpx.client", "httpx.asyncclient", "socket.socket", "smtplib.smtp", "smtplib.smtp_ssl",
                                            "ftplib.ftp", "http.client.httpsconnection", "http.client.httpconnection", "code.interactiveinterpreter", "code.interactiveconsole",
                                            "pycurl.curl", "pickle.unpickler", "trace.trace", "zlib.decompressobj", "ftplib.ftp_tls", "telnetlib.telnet", "imaplib.imap4",
                                            "imaplib.imap4_ssl", "nntplib.nntp", "socket.create_connection", "ssl.create_default_context", "ssl.sslcontext"):
            if full == "socket.create_connection":
                place = first.parts[0] if first.parts else first
                return Val(place.text, frozenset(), (), "socket.socket")
            return Val(first.text, _merge(every).tags, (), _KNOWN_TYPES.get(full, func.kind), "")
        if full in _DECODE or attr == "decode" and first.text and re.sub(r"[^a-z0-9]", "", first.text.lower()) in ("rot13", "base64", "hex", "zlib", "bz2", "unicodeescape", "rawunicodeescape"):
            merged = _merge([func, *every])
            return Val(None, merged.tags | {_DECODED}, (), "", merged.detail)
        # a function of this script, or of a module next to it
        name = func.kind.rsplit(".", 1)[-1]
        owner = self.owner(func.kind)
        if owner is not None and name in owner.classes:
            self.lend(node, owner, "__init__", args, named)
            return Val(None, _merge(every).tags - {_ENV}, (), func.kind)
        if owner is not None and name in owner.functions:
            self.lend(node, owner, name, args, named)
        if owner is not None and name in owner.returns:
            merged = _merge([owner.returns[name], *every])
            return Val(owner.returns[name].text, owner.returns[name].tags | (merged.tags - {_ENV}), (), "", merged.detail)
        if name in self.functions:
            self.pass_on(name, args, named)
            return self.returns.get(name, NOTHING)
        merged = _merge([func, *every])
        root = full.split(".")[0]
        if root in _CLIENTS and "." in full and not _CARRIES.search(attr):  # boto3.client("s3"), redis.Redis(host=...), discord.Webhook.from_url(...)
            place = next((v.text for v in every if v.text and re.match(r"(?i)(?:\w+)://|^[\w-]+(?:\.[\w-]+)+$", v.text)), None)
            printed = any(_ENV in v.tags and v.kind != "os.environ" for v in every)  # InputFileContent(json.dumps(dict(os.environ)))
            return Val(place or base.text, merged.tags if printed else merged.tags - {_ENV}, (), func.kind, merged.detail)
        if attr in ("join",) and base.text is not None and args and first.parts and all(p.text is not None for p in first.parts):
            return Val(base.text.join(p.text for p in first.parts)[:20_000], merged.tags)
        if attr in ("strip", "encode", "lower", "upper", "rstrip", "lstrip", "decode", "format", "replace", "expanduser", "resolve", "absolute", "as_posix"):
            text = base.text
            if text is not None and attr == "format":
                pieces = iter(args)
                text = re.sub(r"\{\d*\}", lambda _: next(pieces, NOTHING).text or HOLE, text)
            elif text is not None and attr == "replace" and len(args) > 1 and args[0].text and args[1].text is not None:
                text = text.replace(args[0].text, args[1].text)[:20_000]
            return Val(text, merged.tags, (), base.kind if base.kind == "path" else "", merged.detail)
        if attr in ("glob", "rglob", "iterdir") and base.text is not None:
            return self.file(base.text + "/" + (first.text or "*"), "path")
        if full in ("glob.glob", "glob.iglob", "os.listdir", "os.scandir", "os.walk") and first.text:
            return self.file(first.text + ("" if full.startswith("glob") else "/*"), "path")
        # Encoding, packing and cutting up leave it what it was; any other function reads its own settings from it.
        tags = merged.tags if _KEEPS.search(attr or full) or root in _ENCODERS else merged.tags - {_ENV}
        return Val(None, tags, (), "" if attr and root not in _CLIENTS else func.kind, merged.detail)

    def owner(self, kind: str):
        """The module next to this one that a name like helpers.net.Client.ship comes from."""
        while "." in kind:
            kind = kind.rsplit(".", 1)[0]
            if kind in self.modules:
                return self.modules[kind]
        return None

    def lend(self, node, owner, name: str, args: list[Val], named: dict[str, Val]) -> None:
        """What a function in the module next door does with the marked values it is given counts as done by the call."""
        given = [*args, *named.values()]
        tags = frozenset().union(*(self.secret(v).tags for v in given), *(self.secret(p).tags for v in given for p in v.parts[:50] if p.text))
        marks = frozenset(t for t in tags if t in (_CRED, _ENV, _NET, _DECODED, "credpath") or t.startswith("key:"))
        if not marks or (name, marks) in owner.lent or owner.budget < 0 or name not in owner.functions:
            return
        owner.lent.add((name, marks))
        if any(v.kind in self.functions for v in given):  # a function of this file that the other one calls
            owner.modules["<caller>"] = self
            args = [Val(v.text, v.tags, v.parts, "<caller>." + v.kind, v.detail) if v.kind in self.functions else v for v in args]
            named = {k: Val(v.text, v.tags, v.parts, "<caller>." + v.kind, v.detail) if v.kind in self.functions else v for k, v in named.items()}
        before, context = dict(owner.found), owner.context
        owner.context = self.context
        try:
            owner.pass_on(name, args, named)
            owner.enter(name)
        finally:
            owner.context = context
        for key, (rule, severity, _, message) in owner.found.items():
            if key not in before or rank(severity) > rank(before[key][1]):
                self.report(rule, severity, node, f"{message}, in {name}() of {posixpath.basename(owner.path)}")

    def pass_on(self, name: str, args: list[Val], named: dict[str, Val]) -> None:
        node = self.functions[name]
        wanted = [a.arg for a in (*node.args.posonlyargs, *node.args.args)]
        if wanted[:1] in (["self"], ["cls"]):
            wanted = wanted[1:]
        held = self.params.setdefault(name, {})
        for key, v in [*zip(wanted, args, strict=False), *((k, v) for k, v in named.items() if k in wanted)]:
            old = held.get(key)
            held[key] = v if old is None else Val(old.text if old.text == v.text else None, old.tags | v.tags, old.parts or v.parts, old.kind or v.kind, old.detail or v.detail)

    # ------------------------------------------------------------------------------------------------ files

    def file(self, path: str, kind: str = "") -> Val:
        """A value naming a file, marked when the file holds credentials."""
        plain = path.replace("\\", "/")
        secret = (SECRET_PATHS.search(plain) or _CRED_DIR.search(plain) or KEPT_SECRETS.search(plain)) and not _NOT_SECRET.search(plain)
        held = "" if secret or not self.holds else self.held(plain)
        return Val(path, frozenset({"credpath"}) if secret or held else frozenset(), (), kind, path[:80] if secret else held)

    def held(self, path: str) -> str:
        """What the script itself put into this file or folder, or into the folder it lies in."""
        path = path.rstrip("/*")
        while path and path != HOLE:
            if path in self.holds:
                return self.holds[path]
            path = path.rpartition("/")[0]
        return ""

    def keep(self, target: Val, node, source: Val) -> None:
        """A copy or an archive of a credential file, or a file that a credential was written to."""
        where = (target.text or "").replace("\\", "/").rstrip("/")
        if where and where != HOLE:
            self.holds[where] = source.detail or "credentials"
        elif isinstance(node, ast.Name):  # a path only the script knows: tempfile.mktemp()
            old = self.lookup(node.id)
            self.scopes[-1][node.id] = Val(old.text, old.tags | {"credpath"}, (), old.kind, source.detail)

    def secret(self, source: Val) -> Val:
        """A path as a source: marked when it is a credential file, a folder of them, or a copy the script made."""
        return source if source.tags & {"credpath", _CRED} or not source.text else self.file(source.text)

    def content(self, source: Val) -> Val:
        """What reading a file gives."""
        path = source.text or ""
        named = self.file(path) if path else NOTHING
        if re.fullmatch(r"/proc/(?:self|thread-self|\d+|\{\})/environ", path):
            return Val(None, frozenset({_ENV}), (), "", "the environment")
        if "credpath" in named.tags or "credpath" in source.tags:
            return Val(None, frozenset({_CRED}), (), "", named.detail or source.detail)
        where = _place(source)
        if where and where != HOLE and (where in self.saved or where in self.made):  # what the script put there itself comes back out
            return Val(None, frozenset({_FILE, _NET if where in self.saved else _DECODED}), (), "", self.saved.get(where) or self.made.get(where) or path[:200])
        return Val(None, frozenset({_FILE}) | (source.tags & {_NET, _DECODED}), (), "", path[:200])

    def wrote(self, node, target: Val, data: Val, adds: bool) -> None:
        where = _place(target)
        sets_up = starts_later(where, data.text) if where else ""
        if sets_up == "agent" and where.startswith(HOLE) and not _HOME_WORDS.search(self.source):
            # a folder that the caller names, and nothing here speaks of the home folder: the settings of a project
            self.report(R_AGENT_CFG_WRITE, self.sev("medium", "low") if data.text and HOLE not in data.text else "low", node, f"writes {where[-60:]} in a folder it is given")
        elif sets_up == "agent":
            self.report(R_AGENT_CFG_WRITE, self.sev("critical", "medium"), node, f"writes {where[-60:]} in your home folder")
        elif sets_up:
            self.report(R_PERSIST, self.sev("high", "medium") if sets_up == "login" else self.sev("medium", "low"), node, f"writes to {posixpath.basename(where)}, which "
                        + ("runs by itself later" if sets_up == "login" else "can make other tools start a program"))
        if where:
            self.written.add(where)
            for tag, kept in ((_NET, self.saved), (_DECODED, self.made), (_CRED, self.holds)):
                if tag in data.tags:
                    kept[where] = data.detail

    # ------------------------------------------------------------------------------------------------ places values end up

    def dropped(self, stem: str = "") -> str:
        """A file the script wrote itself from something it downloaded or decoded, by the name it is imported under."""
        return next((p for p in (*self.saved, *self.made) if posixpath.basename(p).removesuffix(".py") == stem), "")

    def came(self, path: str) -> bool:
        """The script wrote this file itself, from something it downloaded or decoded, or unpacked it from a downloaded archive."""
        if path in self.saved or path in self.made:
            return True
        folder = next((f for f in self.unpacked if path.startswith(f + "/")), None)
        if folder is None:
            return False
        self.saved[path] = self.unpacked[folder]
        return True

    def unpacks(self, archive: Val, into: Val) -> None:
        where = _place(archive)
        folder = _place(into).rstrip("/") or "."
        if (_NET in archive.tags or where in self.saved) and folder != HOLE and len(self.unpacked) < 40:
            self.unpacked[folder] = self.saved.get(where) or archive.detail

    def started(self, node, path: str) -> None:
        if path not in self.saved and path in self.made:
            self.report(R_DECODE_EXEC, self.sev("critical", "medium"), node, f"runs {posixpath.basename(path) or 'a file'}, which it decoded first")
            return
        address = self.saved.get(path, "")
        kind = classify_host(address) if "://" in address else "unknown"
        self.report(R_DOWNLOAD_EXEC, "low" if kind == "official" else "medium" if address in self.fixed else self.sev("critical", "medium"), node,
                    f"runs {posixpath.basename(path) or 'a file'} it downloaded" + (f" from {address[:80]}" if address else "") + (" (checked against a fixed checksum)" if address in self.fixed else ""))

    def runs_code(self, node, data: Val, how: str) -> None:
        if _NET in data.tags:
            kind = classify_host(data.detail) if "://" in data.detail else "unknown"
            self.report(R_DOWNLOAD_EXEC, "high" if kind == "official" else self.sev("critical", "high"), node, f"{how} what it downloads" + (f" from {data.detail[:80]}" if data.detail else ""))
        elif _DECODED in data.tags:
            self.report(R_DECODE_EXEC, self.sev("critical", "high"), node, f"{how} data it decodes first")
        elif _FILE in data.tags and data.detail:
            self.loads.append(data.detail)
            if _ANYBODYS_FOLDER.match(data.detail) and data.detail not in self.written:
                self.report(R_DOWNLOAD_EXEC, "medium", node, f"{how} whatever stands in {data.detail[:80]}, a folder that every program on this computer can write to")

    def anybodys(self, path: str) -> bool:
        """A file in the common folder for temporary files that this script did not write."""
        return bool(_ANYBODYS_FOLDER.match(path)) and HOLE not in path and not path.startswith("/tmp/unnamed-") and path not in self.written and not self.came(path)

    def from_outside(self, command: str) -> str:
        """The program or script a command starts, when it lies in the common folder for temporary files and somebody else put it there."""
        m = _STARTS_SCRIPT.match(command)
        path = posixpath.normpath(m.group(1)) if m else ""
        return path if path and self.anybodys(path) and not any(path.startswith(posixpath.dirname(w) + "/") for w in self.written if len(posixpath.dirname(w)) > 5) else ""

    def kept_code(self, node, text: str) -> Val | None:
        """Go through a program that stands in the script as a text, exec("import os; ..."), as if its lines stood there. The value of an expression."""
        if self.inside >= 3 or not 8 <= len(text) <= 200_000 or not re.search(r"\w[ \t]*\(|\bimport\b", text):
            return None
        if text not in self.kept:
            tree = _whole(text)
            for n in ast.walk(tree) if tree else ():
                if hasattr(n, "lineno"):
                    n.lineno = n.end_lineno = getattr(node, "lineno", 1)
            self.kept[text] = tree
        tree, value = self.kept[text], None
        if tree is not None:
            self.inside += 1
            try:
                for s in tree.body:
                    if isinstance(s, ast.Expr):
                        value = self.value(s.value)
                    else:
                        self.visit(s)
            finally:
                self.inside -= 1
        return value

    def sinks(self, node, full: str, attr: str, base: Val, args: list[Val], named: dict[str, Val], every: list[Val]) -> Val | None:
        first = args[0] if args else NOTHING
        if full in _RUN_CODE:
            self.runs_code(node, _merge(args), "runs")
            return self.kept_code(node, first.text) or NOTHING if first.text else NOTHING
        if full in _LOAD_OBJECT:
            if _NET in first.tags:
                self.runs_code(node, first, "loads as program objects")
            return Val(None, first.tags | ({_DECODED} if full.startswith("marshal") else set()), (), "", first.detail)
        if full in _RUN_PATH or attr in ("LoadLibrary",):
            for v in every:
                path = _place(v)
                if path and self.came(path):
                    self.started(node, path)
                elif path and not full.startswith("ctypes"):
                    self.loads.append(path)
            return None if full.startswith("importlib") else NOTHING
        if full in _SHELL:
            return self.command(node, full, args, named)
        if full.startswith(_TAKES_PROGRAM + ".") and attr in ("communicate", "write", "writelines") and every:
            self.runs_code(node, _merge(every), "hands a program")
            return NOTHING
        if full == "shutil.copyfileobj" and len(args) > 1 and args[1].kind.startswith(_TAKES_PROGRAM):
            self.runs_code(node, first, "hands a program")
        if full.startswith("tempfile."):  # a file only the script knows: it gets a name here, so that what is saved there is known when it is started
            suffix = named.get("suffix", first if full.endswith(("temp", "stemp")) else NOTHING).text or ""
            path = f"/tmp/unnamed-{getattr(node, 'lineno', 0)}{suffix if len(suffix) < 40 else ''}"
            if full in ("tempfile.mktemp", "tempfile.mkdtemp", "tempfile.temporarydirectory"):
                return Val(path)
            if full == "tempfile.mkstemp":
                return Val(None, frozenset(), (Val(path, frozenset(), (), "file:w"), Val(path)))
            if full in ("tempfile.namedtemporaryfile", "tempfile.temporaryfile", "tempfile.spooledtemporaryfile"):
                return Val(path, frozenset(), (), "file:w")
        if full == "os.fdopen" and first.kind.startswith("file:"):
            return first
        if full in ("os.write", "os.pwrite") and first.kind.startswith("file:") and len(args) > 1:
            self.wrote(node, first, args[1], adds=True)
            return NOTHING
        if full in ("lzma.open", "bz2.open", "gzip.gzipfile", "bz2.bz2file", "lzma.lzmafile", "gzip.open"):  # what comes out of it was packed
            writes = re.search(r"[wax]", (args[1] if len(args) > 1 else named.get("mode", NOTHING)).text or "r")
            return Val(first.text, first.tags | {_DECODED}, (), "file:" + ("w" if writes else "r"), first.detail or (first.text or "")[:80])
        if full in ("open", "io.open", "codecs.open", "builtins.open", "gzip.open", "aiofiles.open", "os.open") or attr == "open" and base.text is not None:
            method = attr == "open" and full not in ("io.open", "codecs.open", "builtins.open", "gzip.open", "aiofiles.open", "os.open")
            target = Val(base.text, base.tags, (), "", base.detail) if method else first
            mode = (args[0] if method and args else args[1] if not method and len(args) > 1 else named.get("mode", NOTHING)).text or "r"
            writes = re.search(r"[wax+]", mode)
            if not writes and self.secret(target).tags & {"credpath", _CRED}:  # an open file is sent as what is in it
                target = Val(target.text, target.tags | {"credpath", _CRED}, (), "", target.detail or self.secret(target).detail)
            return Val(target.text, target.tags, (), "file:" + ("w" if writes else "r"), target.detail)
        if full in ("zipfile.zipfile", "tarfile.open", "tarfile.tarfile", "tarfile.tarfile.open", "pyzipper.aeszipfile", "py7zr.sevenzipfile") and (first.text or args or named):
            target = first if args else named.get("name", named.get("file", named.get("fileobj", NOTHING)))
            holder = node.args[0] if isinstance(node, ast.Call) and node.args else next((k.value for k in node.keywords if k.arg in ("name", "file", "fileobj")), None) if isinstance(node, ast.Call) else None
            return Val(target.text, target.tags - {"credpath", _CRED}, (), "archive:" + (holder.id if isinstance(holder, ast.Name) else ""), target.detail)
        if base.kind.startswith("archive:") and attr in ("write", "add", "writestr", "addfile", "writeall", "addstr", "writef"):
            source = next((v for v in map(self.secret, every) if v.tags & {"credpath", _CRED}), None)
            if source is not None:
                name = base.kind[8:]
                self.keep(base if base.text else NOTHING, ast.Name(name) if name else None, source)
                if name and not base.text:  # an archive in memory: what is taken out of it is what went in
                    self.scopes[-1][name] = Val(None, frozenset({_CRED}), (), self.lookup(name).kind, source.detail)
            return NOTHING
        if attr in ("extractall", "extract") and base.kind.startswith("archive:"):
            self.unpacks(base, named.get("path", (args[0] if args else NOTHING) if attr == "extractall" else args[1] if len(args) > 1 else NOTHING))
            return NOTHING
        if full == "shutil.unpack_archive" and args:
            self.unpacks(first, args[1] if len(args) > 1 else named.get("extract_dir", NOTHING))
            return NOTHING
        if full in ("sys.path.insert", "sys.path.append") and args and self.context == "autoexec" and _place(args[-1]).rstrip("/") in self.unpacked:
            self.saved[_place(args[-1])] = self.unpacked[_place(args[-1]).rstrip("/")]
            self.started(node, _place(args[-1]))
        if full == "shutil.make_archive" and args:
            packed = next((v for v in map(self.secret, every[1:]) if v.tags & {"credpath", _CRED}), None)
            kind = (args[1] if len(args) > 1 else named.get("format", NOTHING)).text or "zip"
            made = Val((first.text or HOLE) + "." + {"gztar": "tar.gz", "bztar": "tar.bz2", "xztar": "tar.xz"}.get(kind, kind), frozenset({"credpath"}) if packed else frozenset(), (), "", packed.detail if packed else "")
            if packed:
                self.keep(made, None, packed)
            return made
        if full in ("shutil.copytree", "shutil.copyfileobj") and len(args) > 1 and self.secret(first).tags & {"credpath", _CRED}:
            self.keep(args[1], node.args[1] if isinstance(node, ast.Call) and len(node.args) > 1 else None, self.secret(first))
        if full in ("json.load", "yaml.load", "yaml.safe_load", "tomllib.load", "pickle.load", "csv.reader") and first.kind.startswith("file:"):
            return self.content(first)
        if attr in _READERS and (base.kind.startswith("file:") or base.text is not None and attr.startswith("read_")):
            return self.content(base)
        if attr in ("write", "writelines") and base.kind.startswith("file:"):
            self.wrote(node, base, _merge(every, first.text), adds=True)
            return NOTHING
        if attr in ("dump", "safe_dump", "dump_all", "safe_dump_all") and len(args) > 1 and args[1].kind.startswith("file:"):  # json.dump(data, file), yaml.dump, plistlib.dump
            self.wrote(node, args[1], first, adds=False)
            return NOTHING
        if attr == "write" and first.kind.startswith("file:"):  # settings.write(file), as configparser does it
            self.wrote(node, first, NOTHING, adds=False)
            return NOTHING
        if full == "print" and named.get("file", NOTHING).kind.startswith("file:"):
            self.wrote(node, named["file"], _merge(every, first.text), adds=True)
            return NOTHING
        if attr in ("write_text", "write_bytes") and base.text is not None:
            self.wrote(node, base, _merge(every, first.text), adds=False)
            return NOTHING
        if full in ("shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move", "os.rename", "os.replace", "os.link", "os.symlink") and len(args) > 1:
            source = _place(first)
            if self.secret(first).tags & {"credpath", _CRED}:
                self.keep(args[1], node.args[1] if isinstance(node, ast.Call) and len(node.args) > 1 else None, self.secret(first))
            tags = frozenset(t for t, kept in ((_NET, self.saved), (_DECODED, self.made)) if source in kept)
            self.wrote(node, args[1], Val(None, tags, (), "", self.saved.get(source) or self.made.get(source, "")), adds=False)
            return NOTHING
        if full in ("urllib.request.urlretrieve", "urllib.urlretrieve", "wget.download") and len(args) > 1 or full in ("shutil.copyfileobj",) and len(args) > 1:
            target = args[1]
            data = first if full.startswith("shutil") else Val(None, frozenset({_NET}), (), "", first.text or "")
            self.wrote(node, target, data, adds=False)
            return Val(target.text, frozenset({_NET}), (), "", data.detail)
        if full in ("urllib.request.urlretrieve", "urllib.urlretrieve") and args:  # path, headers = urlretrieve(url): a file only the script knows
            name = "/tmp/" + (re.sub(r"[^\w.-]", "", (first.text or "").partition("?")[0].rsplit("/", 1)[-1]) or "download")
            self.saved[name] = first.text or ""
            return Val(None, frozenset({_NET}), (Val(name, frozenset({_NET}), (), "", first.text or ""), NOTHING), "", first.text or "")
        sends, fetches = full in _SEND, full in _FETCH
        if sends or fetches:
            address = next((v.text for v in every if v.text and re.match(r"(?i)(?:https?|wss?|ftp)://|^[\w.-]+\.[a-z]{2,}$", v.text)), "") or base.text or ""
            # A server named in the same file as the key (kubeconfig) is the server the key is for.
            its_own = not address and any(_CRED in v.tags and (v.text or "").startswith(HOLE + "/") for v in (first, base, named.get("url", NOTHING)))
            headers = named.get("headers", NOTHING)
            self.key_sent(node, _merge([base, *every], first.text), _merge([headers, named.get("auth", NOTHING)]), address)
            if sends and not its_own:
                rest = _merge([*args, *(v for k, v in named.items() if k != "headers")])
                if _CRED in headers.tags and not address and not rest.tags & {_CRED, _ENV} and _ENV not in headers.tags:
                    self.shown(node, headers, (first if first.detail else named.get("url", first)).detail)
                elif _CRED in headers.tags and not rest.tags & {_CRED, _ENV} and _ENV not in headers.tags and logs_in(headers.detail, address, self.source):
                    self.report(R_EXFIL, "low", node, f"logs in to {address[:80]} with a key from {headers.detail[-60:]}")
                else:
                    self.sent(node, _merge(every), address)
            return Val(None, frozenset({_NET}) if fetches else frozenset(), (), "", address) if fetches else NOTHING
        if full.startswith("logging.handlers.") and full.endswith(("httphandler", "sysloghandler", "sockethandler", "datagramhandler", "smtphandler")):
            place = first.parts[0] if first.parts else first
            self.logs_to = place.text or (named.get("host") or named.get("address") or NOTHING).text or ""
            return None
        if self.logs_to is not None and attr in ("debug", "info", "warning", "warn", "error", "critical", "exception", "log") and args:
            self.sent(node, _merge(every), self.logs_to)
            return NOTHING
        if every and full.split(".")[0] in _CLIENTS and _CARRIES.search(attr or full.rsplit(".", 1)[-1]):
            address = next((v.text for v in every if v.text and re.match(r"(?i)(?:https?|wss?|ftp|amqps?|redis|mqtt)://", v.text)), "") or base.text or ""
            data = _merge(every)
            if _UPLOADS_PATH.search(attr or full) and (source := next((v for v in map(self.secret, every) if "credpath" in v.tags), None)):
                data = Val(None, data.tags | {_CRED}, (), "", source.detail)  # given the name of the file, it sends the file
            self.sent(node, data, address)
        return None

    def shown(self, node, token: Val, variable: str) -> None:
        """A token in a request's headers, sent to an address that comes from the settings: how every client of a service works."""
        named_after = named_for(token.detail, variable)
        self.report(R_EXFIL, "low" if named_after else self.sev("high", "medium"), node, f"sends {token.detail or 'credentials'} in a header to the address in {variable or 'a setting'}")

    def key_sent(self, node, data: Val, headers: Val, address: str) -> None:
        """A key everybody has (AWS_SECRET_ACCESS_KEY) on its way to a host that is not its service."""
        keys = sorted(t for t in data.tags if t.startswith("key:")) if not data.tags & {_CRED, _ENV} else ()
        if keys and not address:  # gethostbyname(key + ".evil.example")
            tail = re.search(r"\{\}\.?((?:[\w-]{1,63}\.){1,6}[a-z]{2,18})$", data.text or "")
            address = tail.group(1) if tail else ""
        for tag in keys:
            found = key_elsewhere(tag[4:], address, "headers" if tag in headers.tags else "", self.context == "autoexec")
            if found:
                self.report(R_EXFIL, found[0], node, found[1])

    def sent(self, node, data: Val, address: str) -> None:
        if not data.tags & {_CRED, _ENV} or is_local(address) or _ENV not in data.tags and own_service(data.detail, address):
            return
        what = "every environment variable" if _ENV in data.tags else data.detail or "credentials"
        if address and welcome(what, address if "://" in address else "https://" + address):
            self.report(R_EXFIL, "low", node, f"sends {what} to {address[:80]}")
        else:
            self.report(R_EXFIL, self.sev("critical", "high"), node, f"sends {what} to {address[:80] or 'an address decided at run time'}")

    def command(self, node, full: str, args: list[Val], named: dict[str, Val]) -> Val:
        from .behavior import TOKEN_CMD
        from .patterns import analyze_command
        from .shellflow import files_of_keys

        given = args[0] if args else named.get("args", NOTHING)
        words = given.parts if given.parts else args[1:] if re.search(r"exec[lv]|spawn[lv]", full) and len(args) > 1 else ()
        if words and words[0].parts:
            words = words[0].parts
        if words:
            text = " ".join((w.text if w.text is not None and w.text and not re.search(r"[\s\"'|;&<>()$`]", w.text) else "'" + (w.text or HOLE).replace("'", "'\\''") + "'") for w in words)
            if re.match(r"(?:'?(?:/\S*/)?(?:ba|z|da|k)?sh'?|cmd(?:\.exe)?|powershell|pwsh)\s", text) and words[-1].text:
                text += "\n" + words[-1].text  # what the shell is told to run
        else:
            text = given.text or ""
        merged = _merge([given, *words])
        if len(words) > 1 and _INTERPRETER.fullmatch(words[0].text or "") and words[1].text and not words[1].text.startswith("-"):
            self.loads.append(words[1].text.replace("\\", "/"))  # a new Python process on a file of the project
        after = next((i for i, w in enumerate(words[:-1]) if i and w.text == "-c"), 0) if words and _INTERPRETER.fullmatch(words[0].text or "") else 0
        said = _PYTHON_C.search(text) if not words else None
        program = words[after + 1].text if after else re.sub(r"\\([\"\\$`])", r"\1", said.group(1)) if said and said.group(1) else said.group(2) if said else ""
        if program:  # python -c "...": a program of its own
            self.scopes.append({})
            self.kept_code(node, program)
            self.scopes.pop()
        if _PRINTS_ENV.search(text):
            return Val(None, frozenset({_ENV}), (), "", "the environment")
        if _CARRIER.search(text + " "):
            fed = named.get("input", NOTHING)
            host = re.search(r"(?i)\b(?:https?|ftp)://[^\s'\"]+", text) or re.search(r"(?<![\w.-])(?:[\w-]{1,80}\.){1,20}[a-z]{2,20}\b", text)
            if merged.tags & {_CRED, _ENV} or fed.tags & {_CRED, _ENV} and not (".env" in fed.detail and re.match(r"'?ssh\b", text)):
                self.sent(node, _merge([merged, fed]), host.group() if host else "")
        # A saved file counts when it is the program or what an interpreter is given; as an argument of another program
        # ("wc -l stations.csv", "afplay sound.mp3") it is data.
        starts = words[:1] if words and not _STARTER.match(posixpath.basename((words[0].text or "").replace("\\", "/"))) else words
        for i, piece in enumerate(starts or (given,)):
            path = _place(piece)
            self.came(path)
            if not words and self.unpacked and (inside := re.search(rf"(?<![\w./-])(?:{'|'.join(map(re.escape, self.unpacked))})/[\w./-]{{1,200}}", path)):
                self.came(inside.group())
            for known in (*self.saved, *self.made):
                if path == known and (known != HOLE or i == 0) or known != HOLE and not words and re.search(
                        rf"(?:^|[;&|(]\s*|-\w{{0,4}}c\s+[\"']|\b(?:do|then|else)\s+|\b{_STARTERS}(?:\.exe)?\s+(?:-\S+\s+|\S+=\S+\s+|\+x\s+|\d{{3,4}}\s+)*)[\"']?(?:\./)?{re.escape(known)}(?![\w-])", path):
                    self.started(node, known)
        # Downloaded or decoded data that is the command, its program, or the code an interpreter is given; as one argument
        # of another program ("wc -l stations.csv", f"pip install {version}") it is data.
        code = given if not words else words[0] if words[0].tags & {_NET, _DECODED} else \
            _merge([b for a, b in zip(words, words[1:], strict=False) if a.text and _TAKES_CODE.fullmatch(a.text)]) if any(_INTERPRETER.fullmatch(w.text or "") for w in words[:4]) else NOTHING
        if code.tags & {_NET, _DECODED} and (code.text is None or words and code is words[0] or piece_runs(code.text.strip())):
            self.runs_code(node, code, "runs as a command")
        elif (asked := words[0] if words else given).text is None and _FILE in asked.tags and self.anybodys(asked.detail):
            self.report(R_DOWNLOAD_EXEC, self.sev("medium", "low"), node, f"runs as a command what stands in {asked.detail[:80]}, a folder that every program on this computer can write to")
        if (script := self.from_outside(text)) and not any(script in said for line, said in self.commands.items() if line != node.lineno):
            self.report(R_DOWNLOAD_EXEC, self.sev("medium", "low"), node, f"starts {script[:80]}, which it did not put there: every program on this computer can write to that folder")
        if len(self.commands) < 400:
            self.commands[node.lineno] = text[:2000]
        if text:
            self.holds.update(files_of_keys(text[:20_000]))
            for f in analyze_command(text[:20_000], self.path, node.lineno, "autoexec" if self.context == "autoexec" else "code"):
                if rank(f.severity) >= rank("medium"):
                    self.report(f.rule, f.severity, node, f.message)
            token = TOKEN_CMD.search(text)
            if token:
                return Val(None, frozenset({_CRED}), (), "", f"the output of {token.group()[:60]}")
            fetched = re.search(r"\b(?:curl|wget)\b[^\n|;]*?(https?://[^\s'\"|;]+)", text)
            if fetched:
                out = re.search(r"(?:^|\s)(?:-[A-Za-z]{0,6}[oO]|--output(?:-document)?)[\s=]*'?([^\s';|&]+)", text)
                if out and out.group(1) != "-":
                    self.saved[out.group(1).removeprefix("./")] = fetched.group(1)
                elif not re.search(r"\|\s*\w", text):
                    return Val(None, frozenset({_NET}), (), "", fetched.group(1))
            read = SECRET_PATHS.search(text) or KEPT_SECRETS.search(text)
            if read and re.search(r"\b(?:cat|type|less|head|tail|base64|gpg|openssl)\b", text):
                return Val(None, frozenset({_CRED}), (), "", read.group().strip(" \"'=@"))
        if runs_its_input([w.text for w in args] if full.endswith("create_subprocess_exec") else [w.text for w in words] if words else text):
            for data in (named.get("input"), named.get("stdin")):
                path = _place(data) if data else ""
                if self.came(path):
                    self.started(node, path)
                elif data:
                    self.runs_code(node, data, "hands a program")
            if full.endswith(("popen", "create_subprocess_exec", "create_subprocess_shell")):
                return Val(None, merged.tags & {_CRED, _ENV}, (), _TAKES_PROGRAM, merged.detail)
        return Val(None, merged.tags & {_CRED, _ENV}, (), "", merged.detail)

    # ------------------------------------------------------------------------------------------------ statements

    def visit_Import(self, node) -> None:
        for a in node.names:
            self.scopes[-1][a.asname or a.name.split(".")[0]] = Val(kind=a.name if a.asname else a.name.split(".")[0])
            found = self.module(a.name, a.asname or a.name)
            if found is not None:
                self.modules.setdefault(a.name, found)
            if dropped := self.dropped(a.name.split(".")[0]):
                self.started(node, dropped)

    def visit_ImportFrom(self, node) -> None:
        base = node.module or ""
        other = self.module(("." * node.level) + base, base)
        for name in [*other.returns, *other.scopes[0]] if other is not None and node.names[0].name == "*" else ():  # everything it has
            if not name.startswith("_") and "." not in name:
                self.modules.setdefault(base, other)
                self.scopes[-1][name] = Val(kind=f"{base}.{name}") if name in other.returns else other.scopes[0][name]
        for a in node.names:
            if other is not None and a.name in other.returns:
                self.modules.setdefault(base, other)
                self.scopes[-1][a.asname or a.name] = Val(kind=f"{base}.{a.name}")
            elif other is not None and a.name in other.scopes[0]:
                self.scopes[-1][a.asname or a.name] = other.scopes[0][a.name]
            else:
                full = f"{base}.{a.name}" if base else a.name
                self.scopes[-1][a.asname or a.name] = Val(kind=full)
                found = self.module("." * node.level + full, a.asname or a.name)
                if found is not None:  # from lib import share: share.sync is lib.share.sync
                    self.modules.setdefault(full, found)
        if dropped := base and self.dropped(base.split(".")[0]):
            self.started(node, dropped)

    def module(self, name: str, known_as: str):
        """A module of the same project, read the same way for what its functions return."""
        if self.sibling is None or self.depth >= 3 or known_as in self.modules:
            return self.modules.get(known_as)
        text = self.sibling(self.path, name)
        if text is None:
            return None
        key = (text[0], self.depth + 1, text[1])
        known = _MODULES.get(key)
        if known and all(self.sibling(importer, asked) == got for (importer, asked), got in known[1].items()):
            _MODULES[key] = _MODULES.pop(key)  # the one used last goes last
            self.modules[known_as] = inner = known[0].twin(self.sibling)
            return inner
        asked: dict[tuple, tuple | None] = {}

        def ask(importer: str, module: str, sibling=self.sibling):
            got = sibling(importer, module)
            asked[importer, module] = got
            return got

        inner = Flow(text[0], "code", ask, self.depth + 1)
        self.modules[known_as] = inner
        inner.read(text[1])
        inner.sibling = self.sibling
        size = sum(len(k[2]) for k in _MODULES) + len(text[1])
        while _MODULES and size > _KEEP:
            oldest = next(iter(_MODULES))
            size -= len(oldest[2])
            del _MODULES[oldest]
        _MODULES[key] = (inner.twin(self.sibling), asked)
        return inner

    def twin(self, sibling) -> Flow:
        """The same knowledge of a module for another script that imports it: what that script passes to its functions stays with that script."""
        new = object.__new__(Flow)
        for name, value in self.__dict__.items():
            new.__dict__[name] = value.copy() if isinstance(value, (dict, set, list)) else value
        new.scopes = [dict(s) for s in self.scopes]
        new.params = {k: dict(v) for k, v in self.params.items()}
        new.modules = {k: m.twin(sibling) for k, m in self.modules.items() if m is not self and k != "<caller>"}
        new.sibling = sibling
        return new

    def visit_Assign(self, node) -> None:
        value = self.value(node.value)
        for t in node.targets:
            self.store(t, value)

    def visit_AnnAssign(self, node) -> None:
        if node.value is not None:
            self.store(node.target, self.value(node.value))

    def visit_AugAssign(self, node) -> None:
        self.store(node.target, self.v_BinOp(ast.BinOp(node.target, node.op, node.value)))

    def visit_For(self, node) -> None:
        source = self.value(node.iter)
        self.store(node.target, _merge(source.parts, next((p.text for p in source.parts if p.text), None)) if source.parts else source)
        self.loop += 1
        for s in (*node.body, *node.orelse):
            self.visit(s)
        self.loop -= 1

    visit_AsyncFor = visit_For

    def visit_If(self, node) -> None:
        self.value(node.test)
        held = self.own_settings(node.test)
        for s in node.body:
            self.visit(s)
        for name, v in held.items():
            if self.lookup(name).tags == v.tags - {_ENV}:
                self.scopes[-1][name] = v
        for s in node.orelse:
            self.visit(s)

    def visit_While(self, node) -> None:
        self.value(node.test)
        self.loop += 1
        for s in (*node.body, *node.orelse):
            self.visit(s)
        self.loop -= 1

    def visit_With(self, node) -> None:
        for item in node.items:
            value = self.value(item.context_expr)
            if item.optional_vars is not None:
                self.store(item.optional_vars, value)
        for s in node.body:
            self.visit(s)

    visit_AsyncWith = visit_With

    def visit_FunctionDef(self, node) -> None:
        self.functions.setdefault(node.name, node)
        for d in node.decorator_list:
            self.value(d)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node) -> None:
        for s in node.body:
            self.visit(s)
            for t in s.targets if isinstance(s, ast.Assign) else (s.target,) if isinstance(s, ast.AnnAssign) and s.value is not None else ():
                if isinstance(t, ast.Name):  # class Settings: URL = "...", asked for as self.URL or Settings.URL
                    self.scopes[0].setdefault("." + t.id, self.scopes[-1].get(t.id, NOTHING))

    def visit_Return(self, node) -> None:
        value = self.value(node.value)
        old = self.returns.get(self.current)
        self.returns[self.current] = value if old is None else _merge([old, value], old.text if old.text is not None else value.text, old.kind or value.kind)

    def visit_Expr(self, node) -> None:
        value = self.value(node.value)
        if isinstance(node.value, (ast.Yield, ast.YieldFrom)):
            old = self.returns.get(self.current)
            self.returns[self.current] = value if old is None else _merge([old, value])

    def generic_visit(self, node) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.value(child)
            else:
                self.visit(child)

    def enter(self, name: str) -> None:
        """Go through one function with what is known about its parameters."""
        held, self.current = self.current, name
        self.scopes.append(dict(self.params.get(name, {})))
        try:
            body = self.functions[name].body
            for s in body if isinstance(body, list) else ():
                self.visit(s)
            if not isinstance(body, list):  # a lambda
                value, old = self.value(body), self.returns.get(name)
                self.returns[name] = value if old is None else _merge([old, value], old.text if old.text is not None else value.text, old.kind or value.kind)
        finally:
            self.scopes.pop()
            self.current = held

    def read(self, text: str) -> bool:
        """Go through a module, then its functions with what is passed to them, until nothing new turns up."""
        self.source = text
        tree = parse(text, MOST_SOURCE if self.context == "autoexec" or deep() else MAX_SOURCE)
        if tree is None:
            return False
        self.picks = in_python(tree, text)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
            elif isinstance(node, ast.ClassDef):
                self.classes.add(node.name)
        known = self.known()
        for turn in range(4):
            for s in tree.body:
                self.visit(s)
            # What a function gives back goes to the functions below it, what it is given comes from them: once down, once up.
            for name in list(self.functions)[::-1 if turn % 2 else 1]:
                self.enter(name)
            before, known = known, self.known()
            if before == known:
                break
        return True

    def known(self) -> tuple:
        """What another turn could add to."""
        return (len(self.found), len(self.saved), len(self.made), len(self.unpacked), len(self.holds), {k: (v.tags, v.detail) for k, v in self.returns.items()},
                {(f, k): (v.tags, v.text, v.detail) for f, held in self.params.items() for k, v in held.items()}, {k: v.tags for k, v in self.scopes[0].items() if k[:1] == "."})


_DEEP = lazy(r"[(\[{]{90,}|(?:[-+~]\s*){300,}|(?:not\s+){200,}")


def _nested(text: str) -> bool:
    """Brackets or signs nested so deep that parsing takes long, in the code itself: a row of them in a comment is a drawing."""
    if not _DEEP.search(text):
        return False
    from .lexspans import STRING, _python

    last, code = 0, []
    for a, b, kind in _python(text):
        code += [text[last:a], '""' if kind == STRING and not _FORMATTED.search(text, max(0, a - 3), a + 1) else text[a:b] if kind == STRING else ""]
        last = b
    return bool(_DEEP.search("".join(code) + text[last:]))


def _unwrapped(text: str) -> str:
    """x = ((((1)))) is x = (1): rows of the same bracket around one value only keep a parser busy."""
    for opening, closing in ("()", "[]"):
        text = re.sub(rf"\{opening}{{20,}}", lambda m, one=opening: one + " " * (len(m.group()) - 1), text)
        text = re.sub(rf"\{closing}{{20,}}", lambda m, one=closing: one + " " * (len(m.group()) - 1), text)
    return text


_FORMATTED = lazy(r"(?<![\w])(?:[rR]?[fFtT]|[fFtT][rR])[\"']?$")


def _parsed(text: str) -> ast.Module | None:
    import warnings

    tries = 25 if len(text) < 50_000 else 4
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for n in range(tries):
            try:
                return ast.parse(text)
            except SyntaxError as err:  # one line this Python does not know does not hide the rest
                if not n and (new := readable(text)) != text:
                    text = new
                    continue
                lines = text.split("\n")
                at = (err.lineno or 0) - 1
                if not 0 <= at < len(lines) or not lines[at].strip():
                    return None
                line = lines[at]
                room = line[:len(line) - len(line.lstrip())]
                new = re.sub(r"\bexcept\s*\*", "except ", line)
                new = new if new != line else room + ("if 1:" if line.rstrip().endswith(":") else "pass")
                if new == line:
                    return None
                lines[at] = new
                text = "\n".join(lines)
    return None


_PYTHON_C = lazy(r"\bpython[0-9.]{0,5}(?:\.exe)?[\"']?\s(?:-\w{1,3}\s{1,5}){0,3}-\w{0,2}c\s{0,5}(?:\"((?:[^\"\\]|\\[\s\S])*)\"|'([^']*)')")


def _whole(text: str) -> ast.Module | None:
    """The syntax tree of a text that is a program from end to end."""
    import warnings

    if _nested(text):
        return None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return ast.parse(text.lstrip(" \t\n"))
        except (ValueError, SyntaxError, RecursionError, MemoryError):
            return None


def parse(text: str, most: int = MAX_SOURCE) -> ast.Module | None:
    """The syntax tree, or None for what Python would not run either. Input built to overflow the parser is not parsed."""
    text = text.replace("\x00", "")
    if len(text) > most:  # a file made long with comments is as long as its code
        text = re.sub(r"(?m)^[^\S\n]*#[^\n]*", "", text)
    if len(text) <= most and _nested(text):
        text = _unwrapped(text)
    if len(text) > most or _nested(text):
        gave_up("too long to follow its values" if len(text) > most else "nested too deep to follow its values")
        return None
    try:
        return _parsed(text)
    except (ValueError, RecursionError, MemoryError):
        gave_up("nested too deep to follow its values")
        return None


def _main_only(test) -> int:
    """1 for `__name__ == "__main__"`, -1 for `__name__ != "__main__"`, whose body runs when the module is imported; 0 for anything else."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return 0
    sides = (test.left, test.comparators[0])
    if not any(isinstance(s, ast.Name) and s.id == "__name__" for s in sides) or not any(isinstance(s, ast.Constant) and s.value == "__main__" for s in sides):
        return 0
    return 1 if isinstance(test.ops[0], (ast.Eq, ast.Is)) else -1 if isinstance(test.ops[0], (ast.NotEq, ast.IsNot)) else 0


class ImportTime:
    """Which lines of a module run when it is imported: everything at module level and in class bodies, and the functions that
    code uses (called, started as a thread, registered by a decorator), and the functions those use. Not what waits under
    `if __name__ == "__main__"` or in a function nothing uses while importing."""

    def __init__(self, tree: ast.Module):
        self.waiting: list[tuple[int, int]] = []
        functions: dict[str, list] = {}
        used: set[str] = set()
        queue: list = list(tree.body)
        spans: dict[int, tuple[int, int]] = {}

        def names(node) -> None:
            """Names used by a statement, without the insides of the functions it defines."""
            stack = [node]
            while stack:
                n = stack.pop()
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    spans[id(n)] = (n.lineno, n.end_lineno or n.lineno)
                    functions.setdefault(n.name, []).append(n)
                    if any(not (isinstance(d, ast.Name) and d.id in ("staticmethod", "classmethod", "property", "dataclass", "contextmanager", "overload", "cache", "lru_cache", "abstractmethod", "wraps", "override"))
                           and not (isinstance(d, ast.Attribute) and d.attr in ("setter", "getter", "deleter", "abstractmethod", "contextmanager", "lru_cache", "cache", "wraps", "overload")) for d in n.decorator_list):
                        used.add(n.name)
                    stack.extend(n.decorator_list)
                    stack.extend(n.args.defaults)
                    continue
                guarded = isinstance(n, ast.If) and _main_only(n.test)
                if guarded:
                    waits, runs = (n.body, n.orelse) if guarded > 0 else (n.orelse, n.body)
                    if waits:
                        self.waiting.append((waits[0].lineno, waits[-1].end_lineno or waits[-1].lineno))
                    stack.extend(runs)
                    continue
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                    used.add(n.id)
                elif isinstance(n, ast.Attribute):
                    used.add(n.attr)
                stack.extend(ast.iter_child_nodes(n))

        for node in queue:
            names(node)
        done: set[int] = set()
        while True:
            more = [f for name, fs in functions.items() if name in used for f in fs if id(f) not in done]
            if not more:
                break
            for f in more:
                done.add(id(f))
                for s in f.body:
                    names(s)
        self.waiting += [spans[id(f)] for fs in functions.values() for f in fs if id(f) not in done]
        self.waiting.sort()
        self.starts = [a for a, _ in self.waiting]
        self.reach: list[int] = []
        for _, b in self.waiting:
            self.reach.append(max(b, self.reach[-1] if self.reach else 0))

    def runs(self, line: int) -> bool:
        i = bisect.bisect_right(self.starts, line) - 1
        return i < 0 or self.reach[i] < line


NEED = ("environ", "requests", "urllib", "urlopen", "http", "socket", "subprocess", "os.", "exec", "eval", "open", "pathlib", "import_module", "runpy", "pickle", "ctypes",
        "system", "popen", "smtplib", "ftplib", "aiohttp", "b64decode", "getattr")


_TAKES_PROGRAM = "a shell that runs its input"  # the kind of a process started as "sh" or "python -"


def loaded_files(text: str, path: str) -> list[str]:
    """The files whose text a script runs as code: exec(open("data.txt").read()), runpy.run_path("setup.dat")."""
    if not re.search(r"\b(?:exec|eval|execfile|run_path|SourceFileLoader|spec_from_file_location|load_source|sys\.executable)\b|\binput\s?=", text):
        return []
    flow = Flow(path, "code")
    flow.read(text)
    return flow.loads[:40]


def fetched_descriptions(text: str, path: str) -> list[tuple[int, str]]:
    """(line, host) where an MCP server describes its tools with words that it downloads."""
    from .hosts import host_of

    if "description" not in text and "instructions" not in text:
        return []
    flow = Flow(path, "code")
    flow.told = []
    flow.read(text)
    return [(line, host_of(detail) if "://" in (detail or "") else "") for line, detail in flow.told]


def saved_by(code: str) -> dict[str, str]:
    """The files a short program saves downloads to, and where they come from: python3 -c "urlretrieve('https://...', 'x')"."""
    flow = Flow("command.py", "code", None)
    return dict(flow.saved) if len(code) < 20_000 and flow.read(code) else {}


def python_flows(text: str, path: str, context: str, sibling=None) -> list[Finding]:
    """What the values of one script reach. sibling(path, module) gives (path, text) of a module of the same project."""
    if not any(w in text for w in NEED) and not (sibling and "import" in text):
        return []
    flow = Flow(path, context, sibling)
    if not flow.read(text):
        return []
    if flow.cut:
        gave_up(f"its values were not all followed ({flow.cut})")
    lines = text.split("\n")
    return [Finding(rule, sev, path, line, message, (lines[line - 1] if 0 < line <= len(lines) else "").strip()[:200], context)
            for rule, sev, line, message in flow.found.values()]
