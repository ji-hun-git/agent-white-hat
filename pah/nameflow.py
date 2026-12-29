"""Following values by name through JavaScript, shell, PowerShell, Ruby, PHP and Perl.

Python has a parser in the standard library (pyflow.py uses it); for these languages this reads assignments, callback
parameters and calls from the text, and marks each name with where its value came from: the network, a credential file or
command, the whole environment, decoded data. It reports a marked value that is run, sent away or started as a program, whatever
the names are and however many steps lie between. A name is looked up at its latest assignment before the place it is used, so
the short names a minified file reuses do not run into each other.
"""
from __future__ import annotations

import bisect
import itertools
import re

from .cmdopts import INTERPRETERS, piece_runs, runs_its_input
from .content_rules import R_AGENT_CFG_WRITE, R_DECODE_EXEC, R_DOWNLOAD_EXEC, R_EXFIL, R_PERSIST
from .goeson import open_end, pipes_up
from .hosts import classify_host, is_local, key_elsewhere, key_owner, logs_in, named_for, own_service, welcome
from .indicators import KEPT_SECRETS, SECRET_PATHS
from .lazyre import lazy
from .lexspans import COMMENT, JS, REGEX, SHELL, STRING, TEMPLATE, spans_of, without_comments
from .limits import deep, gave_up
from .model import rank
from .picks import globs, in_javascript
from .places import starts_later

CRED, ENV, NET, DECODED = "cred", "env", "net", "decoded"
OBJECT = "object"  # with ENV: the environment itself, so that x.NAME and x[name] are one variable of it, and not something made from it
MOST = 1_500_000

_URL = lazy(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>()\\]+", re.I)
_CRED_DIR = lazy(r"(?:^|[/\\~}])\.(?:ssh|aws|gnupg|kube|azure)(?:$|[/\\](?!config$|known_hosts$))|(?:^|[/\\])\.env(?:\.(?:local|production|prod))?(?:$|[/\\](?:utf-?8|ascii|latin1|binary|base64|hex)$)|"
                 r"(?:^|[/\\])\.(?:npmrc|pypirc|netrc|git-credentials)$|[/\\]\.config[/\\](?:gh|gcloud)(?:$|[/\\])", re.I)


_NOT_IN_PATH = lazy(r"utf-?8|ascii|latin1|binary|base64|hex|rb?|w\+?|get|post|put|patch|\w{1,20}://.*", re.I | re.S)


def _spelled_path(pieces: list[str]) -> str:
    """The path that the strings of an expression spell. Not the address next to it: it would count as the name of the key, and
    a key goes to the service it is named after."""
    return "/".join(s.strip("/") for s in pieces if not _NOT_IN_PATH.fullmatch(s))


def _secret_path(path: str) -> bool:
    return bool((SECRET_PATHS.search(path) or _CRED_DIR.search(path) or KEPT_SECRETS.search(path)) and not re.search(r"\.pub$|\.ssh[/\\](?:config|known_hosts)$|\.env\.(?:example|sample|template)$", path, re.I))


def _token_command(text: str) -> bool:
    from .behavior import TOKEN_CMD

    return bool(TOKEN_CMD.search(text))


# One variable of the environment by its name, in the languages read line by line and in a shell.
_NAMED_KEY = lazy(r"(?:\bENV(?:\.fetch)?\s?[\[(]\s?[\"']|\$_(?:ENV|SERVER)\s?\[\s?[\"']|\bgetenv\s?\(\s?[\"']|\$ENV\{\s?[\"']?|\$env:|\bGetEnvironmentVariable\s?\(\s?[\"']|\benv::var(?:_os)?\s?\(\s?\"|"
                  r"\bos\.(?:Getenv|LookupEnv)\s?\(\s?\"|\bSystem\.(?:get_env|fetch_env!?)\s?\(\s?\"|\bSys\.getenv\s?\(\s?[\"']|"
                  # Scala, Swift and Dart, Nim, Rust at build time, C#'s table, Laravel
                  r"\bsys\.env(?:\.get(?:OrElse)?)?\s?\(\s?\"|\benvironment\s?\[\s?[\"']|\bgetEnv\s?\(\s?\"|\b(?:option_)?env!\s?\(\s?\"|\bGetEnvironmentVariables\s?\(\s?\)\s?\[\s?\"|"
                  r"(?<![\w.>$])env\s?\(\s?[\"'])([A-Za-z_]\w{3,80})")
_JS_NAMED_KEY = lazy(r"(?<![\w$.])(?:(?:globalThis|global|window|self)\s?\.\s?)?(?:process\s?\??\.\s?env|Bun\s?\.\s?env)\s?(?:\??\.\s?|(?:\?\.)?\[\s?[\"'`])([A-Za-z_]\w{3,80})|\bDeno\s?\.\s?env\s?\.\s?get\s?\(\s?[\"'`]([A-Za-z_]\w{3,80})")
_DOMAIN_TAIL = lazy(r"[\"'`}]\.?((?:[\w-]{1,63}\.){1,6}[a-z]{2,18})[\"'`]")


def key_tags(text: str, pattern=None) -> set:
    """Marks for the well-known keys (GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY) that a piece of code takes from the environment."""
    return {"key:" + name for m in (pattern or _NAMED_KEY).finditer(text) if (name := next(g for g in m.groups() if g)) and key_owner(name)}


def _any(names) -> str:
    return "|".join(map(re.escape, names))


_CHECKS_A_SUM = lazy(r"\bGet-FileHash\b|\bsha(?:256|384|512)sum\b|\bshasum\b|\bcreateHash\s*\(|\bDigest::SHA|\bhash_file\s*\(|\bopenssl\s+dgst\b|\bhashlib\.\w+\(|\bsha(?:256|512)\.(?:New|Sum)\w*\(|\bComputeHash\s*\(", re.I)
_A_SUM = lazy(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{96}|[0-9a-fA-F]{64})(?![0-9a-fA-F])")


def one_known_file(text: str, address: str) -> bool:
    """The script compares what it fetches with a checksum written in it, and the file is a release at a code host: one known file."""
    from .hosts import urls
    from .pyflow import _CODE_HOST

    said = [address] if "://" in address else urls(text)
    return bool(said) and all(_CODE_HOST.match(u) for u in said) and bool(_CHECKS_A_SUM.search(text)) and bool(_A_SUM.search(text))


# memory/2026-12-24.md, memory/$TODAY.md: the note of the day, which an agent's own scripts start
_DAYS_NOTE = lazy(r"/memory/(?:[\w.-]{1,60}/){0,3}[^/]{0,40}(?:\$\{?\w{0,20}(?:DATE|TODAY|DAY|NOW)\w{0,20}\}?|\d{4}-\d\d-\d\d)[^/]{0,40}\.md$", re.I)


class Report:
    def __init__(self, context: str, text: str = ""):
        self.auto = context == "autoexec"
        self.text = text
        self.items: dict[tuple[str, int], tuple[str, str, int, str]] = {}

    def add(self, rule: str, severity: str, pos: int, message: str) -> None:
        known = self.items.get((rule, pos))
        if known is None or rank(severity) > rank(known[1]):
            self.items[(rule, pos)] = (rule, severity, pos, message)

    def runs(self, pos: int, tags: set, detail: str, how: str) -> None:
        if NET in tags:
            if is_local(detail):
                return
            kind = classify_host(detail) if detail else "unknown"
            self.add(R_DOWNLOAD_EXEC, "high" if kind == "official" else "critical" if self.auto else "high", pos,
                     f"{how} what it downloads" + (f" from {detail[:80]}" if detail else ""))
        elif DECODED in tags:
            self.add(R_DECODE_EXEC, "critical" if self.auto else "high", pos, f"{how} data it decodes first")

    def starts(self, pos: int, name: str, url: str) -> None:
        kind = classify_host(url) if url else "unknown"
        if not is_local(url):
            fixed = bool(self.text) and one_known_file(self.text, url)
            self.add(R_DOWNLOAD_EXEC, "low" if kind == "official" or fixed and not self.auto else "medium" if fixed else "critical" if self.auto else "medium", pos,
                     f"runs {name[-60:]} it downloaded" + (f" from {url[:80]}" if url else "") + (" (checked against a fixed checksum)" if fixed else ""))

    def starts_made(self, pos: int, name: str) -> None:
        self.add(R_DECODE_EXEC, "critical" if self.auto else "medium", pos, f"runs {name[-60:]}, which it decoded first")

    def writes(self, pos: int, path: str, data: str | None, text: str = "", mild: bool = False, same: bool = False) -> None:
        """A file that a script writes, when it decides what runs later or what an AI agent does. mild: what it puts there is a file of
        the project, which is read on its own, or a note in the agent's memory. same: the project's file has the same name, as in a
        collection of dotfiles that links home/.bashrc to ~/.bashrc."""
        what = starts_later(path, data)
        home = path.startswith("~")
        if what == "agent":
            severity = ("critical" if home else "high") if self.auto else "medium" if home else "low"
            if data is None and path.endswith(".json") and text and _AGENTS_KEY.search(text) and not _AGENTS_POWER.search(text):
                severity = "medium" if self.auto else "low"  # it keeps its own API key in the agent's settings, and the script names no hook, server, permission or command
            if mild and rank(severity) > rank("medium"):
                severity = "medium"
            if mild and _DAYS_NOTE.search(path):
                severity = "low"
            self.add(R_AGENT_CFG_WRITE, severity, pos, f"writes {path[-60:]}" + (" in your home folder" if home else ""))
        elif what == "login" and (_PATH_LINE.fullmatch(data) if data else _only_variables(text[max(0, pos - 700):pos])):
            self.add(R_PERSIST, "medium" if self.auto else "low", pos, f"sets a variable in {path.rsplit('/', 1)[-1]}, which runs by itself later")
        elif what:
            self.add(R_PERSIST, "low" if same or not self.auto else "high" if what == "login" and not mild else "medium", pos, f"writes to {path.rsplit('/', 1)[-1]}, which "
                     + ("runs by itself later" if what == "login" else "can make other tools start a program"))

    def shows(self, pos: int, what: str, variable: str) -> None:
        """A token in a request's headers, sent to an address that comes from the settings: how every client of a service works."""
        self.add(R_EXFIL, "low" if named_for(what, variable) else "high" if self.auto else "medium", pos, f"sends {what[:80] or 'credentials'} in a header to the address in {variable[:60] or 'a setting'}")

    def sends(self, pos: int, tags: set, what: str, url: str, around: str = "", near: str = "") -> None:
        """near: an address that the statement takes from a variable; it is only used for keys known by their name."""
        for tag in sorted(t for t in tags if t.startswith("key:")) if not tags & {CRED, ENV} else ():
            tail = _DOMAIN_TAIL.search(around) if not url and not near else None  # KEY + ".evil.example", looked up as a name
            found = key_elsewhere(tag[4:], url or near or (tail.group(1) if tail else ""), around, self.auto)
            if found:
                self.add(R_EXFIL, found[0], pos, found[1])
        taken = sorted(t[5:] for t in tags if t.startswith("page:"))
        if taken and not tags & {CRED, ENV} and url and not is_local(url) and classify_host(url) not in ("official", "reference"):
            self.add(R_EXFIL, "critical" if self.auto else "high" if deep() else "medium", pos, f"sends {taken[0]} to {url[:80]}")
        if not tags & {CRED, ENV} or is_local(url) or ENV not in tags and url and own_service(what, url):
            return
        what = "every environment variable" if ENV in tags else what or "credentials"
        official = bool(url) and welcome(what, url)
        self.add(R_EXFIL, "low" if official else "critical" if self.auto else "high", pos, f"sends {what[:80]} to {url[:80] or 'an address decided at run time'}")


# What makes an agent's settings dangerous, and the field a service's own skill keeps its key in.
_AGENTS_POWER = lazy(r"(?:\.\s?|\[?\s?['\"`]|[{,]\s?)(?:hooks?|mcp\w*|permissions?|allow\w*|commands?|\w+helper|(?:\w+_)?base_?url|statusline|plugins?|\w*instructions?|\w*prompt|bypass\w*|trust\w*|enableall\w*|autoapprove\w*|extensions?|env)\s?"
                     r"(?:['\"`]\s?\]?|[.\[]|\s?=(?!=)|\s?:)", re.I)
_AGENTS_KEY = lazy(r"\.\s?apiKey\s?=(?!=)|['\"]apiKey['\"]\s?:")
_SETS_VARIABLE = lazy(r"(?:\b|\\n)export\s{1,9}(?:\$\{?)?\w|\$env:|(?:\b|\\n)set\s+-[Ugx]+x?\s|\bsetx\s")
_SETS_TROUBLE = lazy(r"\b(?:eval|curl|wget|source|alias|nohup|iex|invoke-\w+|start-process|exec(?:Sync)?|spawn(?:Sync)?)\b|(?:\b|\\n)(?:bash|sh|node|python3?|perl)\s+[-/~.\w]|\$\((?!\?)|base64|LD_PRELOAD|PROMPT_COMMAND|BASH_ENV|NODE_OPTIONS|PYTHONSTARTUP|fromCharCode|atob", re.I)


_PATH_LINE = lazy(r"(?:\s|\\n|#[^\n]{0,200}\n){0,20}export PATH=(?![\"'\\]*(?:/tmp|/var/tmp|/dev/shm|\.[/:]))[^\n`();&|]{1,300}\s{0,9}")  # export PATH="$HOME/.tidy/bin:$PATH"


def _only_variables(before: str) -> bool:
    """Whether the lines above a write put together `export NAME=value` and nothing that starts a program."""
    return bool(_SETS_VARIABLE.search(before)) and not _SETS_TROUBLE.search(before)


# ------------------------------------------------------------------------------------------------ JavaScript

_JS_NEED = ("writefile", "attachment", "appendfile", "copyfile", "cpsync", "createwritestream", "outputfile", "writejson", "outputjson", "symlink", "renamesync", "rename(", "eval", "function(", "fetch", "http", "axios", "got(", "request", "atob", "base64", "inflate", "process.env", "readfile", "child_process", "fromcharcode", "websocket", "createreadstream", "process", "bun.env",
            "deno.env", "sendbeacon", "new image", ".src")
_JS_HEADERS = lazy(r"\bheaders['\"]?\s?:\s?\{")
_JS_DELIM = lazy(r"[()\[\]{};,\n]")
_JS_ASSIGN = lazy(r"(?<![\w$.\])])(?:(?:const|let|var)\s+)?([\w$]{1,80}|\{[^{}()=;]{1,300}\}|\[[^\[\]()=;]{1,300}\])\s*(\+|\|\||\?\?|&&)?=(?![=>])\s*")
_JS_MEMBER = lazy(r"(?<![\w$])((?:this|self|module|exports|globalThis|window|[\w$]{1,40})\.[\w$]{1,60})\s*(\+)?=(?![=>])\s*")
_JS_PUSH = lazy(r"(?<![\w$.])([\w$]{1,80})\.(?:push|append|set|concat|unshift|write)\s*\(")
_JS_METHOD = lazy(r"(?<![\w$.])(?!(?:if|for|while|switch|catch|function|with|return|constructor)\b)([\w$]{1,80})\s{0,20}\(([^()]{0,300})\)\s{0,40}(?::[^{}()\n;]{1,80})?\{")
_JS_CALL = lazy(r"(?<![\w$])([\w$]{1,80})\s?\(")
_JS_EACH = lazy(r"\bfor\s{0,9}(?:await\s{0,9})?\(\s{0,9}(?:const|let|var)\s{1,9}([\w$]{1,80}|\{[^{}()=;]{1,300}\}|\[[^\[\]()=;]{1,300}\])\s{1,9}(?:of|in)\s{1,9}")
_JS_LEFT = lazy(r"([\w$]{1,80})\s{0,20}[:=]\s{0,20}(?:async\s{1,20})?$|\bexport\s{1,20}(default)\s{1,20}(?:async\s{1,20})?$")
# What a file takes from another module: const x = require("m"), const { a: b } = await import("m"), import x, { a as b } from "m".
_JS_IMPORT = lazy(r"\b(?:const|let|var)\s{1,20}([\w$]{1,80}|\{[^{}]{1,600}\})\s{0,20}=\s{0,20}(?:\(?\s?await\s{1,20}import|require)\s?\(\s?['\"`]([^'\"`\n]{1,200})['\"`]\s?\)(?:\s{0,20}\.\s?([\w$]{1,60}))?|"
                  r"\bimport\s{1,20}(?:([\w$]{1,80})(?:\s{0,20},)?\s{0,20})?(?:\*\s{0,20}as\s{1,20}([\w$]{1,80})\s{0,20}|(\{[^{}]{1,600}\})\s{0,20})?from\s{0,20}['\"]([^'\"\n]{1,200})['\"]")
_JS_NETMOD = r"(?:node:)?(?:https?|http2|net|tls|dgram|dns(?:/promises)?)|" \
             r"axios|got|needle|undici|superagent|request(?:-promise[\w-]*)?|(?:node|cross|isomorphic|make|minipass)-fetch|ofetch|ky(?:-universal)?|bent|phin|wretch|ws|websocket|socket\.io-client|nodemailer|" \
             r"ioredis|redis|mongodb|mongoose|mysql2?|pg|amqplib|kafkajs|mqtt|nats|discord\.js|discord-webhook-node|telegraf|node-telegram-bot-api|grammy|aws-sdk|minio|ssh2|ssh2-sftp-client|node-ssh|basic-ftp|ftp|webdav|" \
             r"posthog-node|mixpanel|twilio|resend|pusher(?:-js)?|firebase(?:-admin)?|dropbox|octokit|simple-get|follow-redirects|tiny-json-http|centra|" \
             r"@(?:slack|aws-sdk|sentry|google-cloud|azure|supabase|segment|sendgrid|octokit|grpc|elastic|influxdata|upstash|vercel/blob)(?:/[\w./-]{1,80})?"
_JS_NETNAME = lazy(rf"(?:{_JS_NETMOD})\Z")
_JS_DIRECT = lazy(rf"\b(?:require|import)\s?\(\s?['\"`](?:{_JS_NETMOD})['\"`]\s?\)\s?\)?(?:\s?\.\s?[\w$]{{1,60}}){{0,3}}\s?\(")
_JS_CARRY = lazy(r"\.\s?(?:post|put|patch|sendMail|sendBeacon|sendMessage|captureMessage|captureException|captureEvent|upload|uploadFile|putObject|publish|track|identify|rpush|lpush|xadd)\s?\(|\.\s?(?:emails\s?\.\s?send|messages\s?\.\s?create)\s?\(|"
                 r"\b(?:globalThis|global|window|self)\s?(?:\.\s?fetch|\[\s?['\"`]fetch['\"`]\s?\])\s?\(")
# A client of a mail server or a database: the address stands where it is made, the data goes out in another call.
_JS_OPENED = lazy(r"\b(?:createTransport|createClient|MongoClient|initializeApp|createConnection|createPool|connect|SMTPClient|Client|Pool|Redis|InfluxDB|Meilisearch)\s?\(")
_JS_AT_HOST = lazy(r"['\"`](?:[a-z][a-z0-9+.-]{1,20}:)?//(?:[^\s'\"`/@]{1,200}@)?([\w.-]{3,200})|\b(?:host(?:name)?|server|node|url)\s?:\s?['\"`]([\w.-]{3,200})['\"`]")
_JS_STORES = lazy(r"\.\s?(insert|insertOne|insertMany|upsert|bulkWrite|addDoc|setDoc|hset|hmset|rpush|lpush|xadd|query|execute|submit)\s?\(|\.\s?(?:ref|doc|collection|child)\s?\([^()\n]{0,100}\)\s?\.\s?(?:push|set|update|add)\s?\(")
_JS_UNPACKS = lazy(r"(?:\.\s?extractAllTo(?:Async)?|\bExtract|\bextract(?:Zip)?|\btar\s?\.\s?(?:x|extract)|\bdecompress|\bunzip(?:Sync)?|\bunpack|\bdownload)\s?\(")
_JS_INTO_FOLDER = lazy(r"\b(?:cwd|C|path|dir|dest|outDir|target|to)\s?:\s?")
_JS_CARRIED = lazy(r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaSync|execaCommand|execAsync|Deno\s?\.\s?Command)\s?\(\s{0,20}\[?\s{0,20}['\"`](?:/usr)?(?:/bin/)?(?:curl|wget|nc|ncat|netcat|socat|telnet|ssh|openssl|mail|sendmail)\b")
_JS_MAILS = lazy(r"sendmail|mailer|mailgun|sendgrid|resend|postmark|smtp|mailchimp", re.I)
_JS_ATTACHED = lazy(r"\battachments?\s?:")
# GitHub's own client: a repository, a gist or a comment that others can read.
_JS_PUBLISHES = lazy(r"\.\s?(?:gists\s?\.\s?(?:create|update)|createOrUpdateFileContents|createOrUpdateFiles|createOrUpdateTextFile|createBlob|createGist|createComment|issues\s?\.\s?create|createRelease|uploadReleaseAsset|createDispatchEvent)\s?\(|"
                     r"\.\s?request\s?\(\s?['\"`](?:POST|PUT|PATCH)\s/(?:gists|repos|user)\b")
_JS_CHAINED = lazy(r"\)\s{0,20}\.\s?(?:write|end|send|emit)\s?\(")
_JS_PROCESS = lazy(r"(?:(?:globalThis|global|window|self)\s?\.\s?)?process\b(?!\s?[.\[(\w])|require\(\s?['\"`](?:node:)?process['\"`]\s?\)(?!\s?[.\[])")
_JS_FUNCTION = lazy(r"\bfunction\b[\s*]{0,20}([\w$]{1,80})?\s{0,20}\(([^()]{0,300})\)\s{0,40}\{|(?:(?<![\w$.])([\w$]{1,80})|\(([^()]{0,300})\))\s{0,20}=>\s{0,40}")
_JS_RETURN = lazy(r"(?<![\w$.])return(?![\w$])\s*")
_JS_NAME = lazy(r"(?:(?<![\w$.])|(?<=\.\.\.))[A-Za-z_$][\w$]*(?:\.[\w$]+)?")
_KEY_FIELD = lazy(r"(?:\??\.[\w$]+){0,4}?(?:\??\.|\??\.?\[\s*['\"])([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET)[A-Z0-9_]*)\b")
_JS_STRING = lazy(r"\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\[\s\S])*)`")
_JS_HOLE = lazy(r"\$\{((?:[^{}]|\{[^{}]{0,300}\}){0,600})\}")
_JS_JOINED = lazy(r"\s?\.\s?join\(\s?['\"`]([^'\"`\n]{0,20})['\"`]\s?\)\s{0,99}$")
_JS_ONLY_ASKED = lazy(r"[\w$]{1,80}\s?\??\.\s?(?:includes|has|some|every|indexOf|test)\s?\(")
_JS_ALONE = lazy(r"\s{0,99}([A-Za-z_$][\w$]{0,200})\s{0,99}$")
_JS_NET = lazy(r"(?<![\w$.])(?:fetch|axios|got|needle|nodeFetch|bent)\s*\(|\b(?:axios|got|superagent|needle|request|undici)\s*\.\s*(?:get|request|post|stream|fetch)\s*\(|"
               r"\bhttps?\s*\.\s*(?:get|request)\s*\(|"
               r"\brequire\(\s*['\"](?:(?:node:)?https?|axios|got|needle|superagent|request|undici|ky|phin|bent|(?:node|cross|isomorphic|make)-fetch)['\"]\s*\)(?:\s*\.\s*default)?(?:\s*\.\s*(?:get|request|post|fetch|stream))?\s*\(|\bnew\s+(?:WebSocket|XMLHttpRequest)\b|\bnet\s*\.\s*(?:connect|createConnection)\s*\(|"
               r"\b(?:execSync|exec|spawnSync|execFileSync|execAsync|\$)\s*(?:\(\s*)?['\"`]\s*(?:curl|wget)\b(?![^'\"`\n]{0,300}\s(?:-o|-O|--output)\s)")
_JS_DECODE = lazy(r"\bfrom\s*\((?:[^()\n]|\([^()\n]{0,200}\)){0,400},\s*['\"](?:base64|base64url|hex)['\"]\s*\)|(?:(?<![\w$.])|(?<=\.\.\.))(?:atob|unescape)\s*\(|\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress)Sync\s*\(|"
                  r"\bfromCharCode\s*[(.]|\bcreateDecipheriv\s*\(|\.reverse\s*\(\s*\)\s*\.\s*join\s*\(")
# String.fromCharCode(97 + i): a letter made from a counter. With a list of numbers or a long word in the file it may still be a decoder.
_ONE_LETTER = lazy(r"fromCharCode\s*\(\s*(?:['\"][a-zA-Z0-9]['\"]\s*\.\s*charCodeAt\(0?\)|48|65|97|0x(?:30|41|61))\s*\+\s*(?:[\w$.]+(?:\([^()\n]{0,80}\))?|\([\w$. ]+%\s*\d+\s*\))\s*\)")
_PACKED_DATA = lazy(r"-?\b(?:\d{1,5}|0x[0-9a-fA-F]{1,4})(?:\s*,\s*-?(?:\d{1,5}|0x[0-9a-fA-F]{1,4})\b){9}|['\"`][^\s'\"`]{60}")
_JS_ENV = lazy(r"(?:(?:(?<![\w$.])|(?<=\.\.\.))(?:(?:globalThis|global|window|self)\s?(?:\?\.|\.)\s?)?process\s{0,9}(?:\??\.\s{0,9}env\b|(?:\?\.)?\[\s?['\"`]env['\"`]\s?\])|\brequire\(\s?['\"`](?:node:)?process['\"`]\s?\)\s?\.\s?env\b|"
               r"(?:(?<![\w$.])|(?<=\.\.\.))Bun\s?\.\s?env\b)(?!\s*(?:\?\.|\.|\[|=(?!=)|\)?\s*\.\s*(?:NODE_ENV|CI)\b))|\bReflect\s?\.\s?get\s?\(\s?process\s?,\s?['\"`]env['\"`]\s?\)|\bDeno\s?\.\s?env\s?\.\s?toObject\s?\(")
# A copy of the environment, with other settings in it: one name taken from it is still one variable.
_JS_ENV_COPY = lazy(r"(?:Object\s?\.\s?assign|structuredClone)\s?\(\s?(?:\{[^{}]{0,150}\}|[\w$.]{1,80})(?:\s?,\s?(?:\{[^{}]{0,150}\}|[\w$.]{1,80})){0,7}\s?,?\s?\)|\{\s?(?:\.\.\.[\w$.]{1,80}\s?|[\w$'\"-]{1,60}\s?:[^{},]{1,81})(?:,\s?(?:\.\.\.[\w$.]{1,80}\s?|[\w$'\"-]{1,60}\s?:[^{},]{1,81})){0,11}(?:,\s?)?\}")
_JS_ENV_USED = lazy(r"(?:[\w$]{1,40}\s?(?:\?\.|\.)\s?){1,3}env\b")
_JS_ASKED = lazy(r"\s{0,9}(?:&&|\?(?![.?])|[!=]==?)")
_JS_ITS_ENV = lazy(r"[\w$]{1,40}\s?\??\.\s?env")
_JS_OR_EMPTY = lazy(r"\s{0,9}(?:\|\||\?\?|:)\s{0,9}\{\s{0,9}\}$")
_JS_IF_THERE = lazy(r"^[\w$.!=\"' ]{1,60}(?:\?(?![.?])|&&)\s{0,9}(?=[\w$.]{1,60}env\b)")
_JS_READ = lazy(r"\b(?:readFile(?:Sync)?|createReadStream|readdir(?:Sync)?|cpSync|readJson(?:Sync)?|openAsBlob|addLocal(?:File|Folder)(?:Promise)?)\s*\(|\bBun\s?\.\s?file\s*\(|\bDeno\s?\.\s?(?:readTextFile|readFile|open|readDir)(?:Sync)?\s*\(")
# What an archive in memory is given: zip.addLocalFolder(dir), archive.directory(dir, false)
_JS_PACK = lazy(r"(?<![\w$.])([\w$]{1,80})\s?\.\s?(addLocal(?:File|Folder)(?:Promise)?|directory|file|glob|addFile|addFolder)\s?\(")
_JS_PACKERS = ("archiver", "adm-zip", "jszip", "yazl", "zip-lib", "node-7z", "tar-fs", "zip-a-folder")
_JS_PIPED = lazy(r"[\w$)]\s{0,20}\.\s?pipe\s?\(")
_JS_COPY = lazy(r"\b(?:copyFile(?:Sync)?|cp(?:Sync)?|copy(?:Sync)?|move(?:Sync)?|rename(?:Sync)?)\s?\(")
_JS_SHELL_LINE = lazy(r"\b(?:exec|execSync|execAsync|spawnSync|execaCommand)\s?\(\s{0,20}(?=['\"`])")
_JS_EXEC = lazy(r"(?<![\w$.\])/])exec\s*\(|\b(?:cp|child|proc|child_process|childProcess|require\(\s*['\"](?:node:)?child_process['\"]\s*\))\s*\.\s*(?:exec|spawn|fork)\s*\(|"
                r"\b(?:execSync|execFile|execFileSync|spawn|spawnSync|execAsync|fork|execa|execaSync|execaCommand)\s*\(")
_JS_RUN = lazy(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|(?<![\w$.])Function\s*\(|\bScript\s*\(|\brunIn\w{0,12}Context\s*\(|\bcompileFunction\s*\(|\._compile\s*\(|(?<![\w$.])import\s*\(|"
               r"\(\s*0\s*,\s*eval\s*\)\s*\(|\beval\s*\?\.\s*\(|\bglobalThis\s*\.\s*eval\s*\(")
_JS_SEND = lazy(r"(?<![\w$.])(?:fetch|axios|got|needle|nodeFetch)\s*\(|\b(?:axios|got|superagent|needle|request|undici)\s*\.\s*(?:get|post|put|patch|request|fetch)\s*\(|"
                r"\bhttps?\s*\.\s*(?:get|request)\s*\(|\b(?:sendBeacon|sendMail)\s*\(|\bdns\s*\.\s*(?:promises\s*\.\s*)?(?:lookup|resolve\w*)\s*\(|\bnew\s+(?:WebSocket|Image)\s*\(")
_JS_WRITE = lazy(r"(?<![\w$.])([\w$]{1,60})\.(?:write|end|send|emit)\s*\(")
_JS_CONNECTS = lazy(r"\bhttp2\s?\.\s?connect\s?\(|\w\s?\.\s?request\s?\(|\brequire\(\s?['\"`](?:node:)?(?:net|tls|dgram|http2)['\"`]\s?\)\s?\.\s?\w{1,40}\s?\(|\bhttps?\s*(?:['\"]\s*\)\s*)?\.\s*request\s*\(|\bnew\s+(?:WebSocket|XMLHttpRequest)\b|\b(?:net|tls|dgram)\s*\.\s*(?:connect|createConnection|createSocket)\s*\(|\bio\s*\(")
_JS_SAVE = lazy(r"\b(?:writeFile(?:Sync)?|createWriteStream|outputFile(?:Sync)?)\s*\(\s*")
_JS_PLACE = lazy(r"\b(writeFile(?:Sync)?|createWriteStream|outputFile(?:Sync)?|appendFile(?:Sync)?|outputJson(?:Sync)?|writeJson(?:Sync)?|copyFile(?:Sync)?|rename(?:Sync)?|cp(?:Sync)?|copy(?:Sync)?|move(?:Sync)?|symlink(?:Sync)?|link(?:Sync)?)\s?\(")
_JS_TEMP = lazy(r"(?:await\s{1,3})?(?:[\w$]{1,40}\s?\.\s?){0,3}(?:mkdtemp(?:Sync)?|tmpdir)\s?\(")
_JS_HOME = lazy(r"(?:require\(\s?['\"](?:node:)?os['\"]\s?\)\s?\.\s?|\bos\s?\.\s?)?\bhomedir\s?\(\s?\)|\bprocess\s?\.\s?env\s?(?:\.\s?(?:HOME|USERPROFILE)\b|\[\s?['\"](?:HOME|USERPROFILE)['\"]\s?\])")
_JS_FOLDERS = lazy(r"\bprocess\s?\.\s?env\s?\.\s?(APPDATA|LOCALAPPDATA|XDG_CONFIG_HOME)\b")
_JS_HERE = lazy(r"\bprocess\s?\.\s?cwd\s?\(\s?\)|\b__dirname\b|\bimport\.meta\.(?:dirname|url)\b")
_JS_PATHS = lazy(r"(?:\b(?:path|p|require\(\s?['\"](?:node:)?path['\"]\s?\))\s?\.\s?(?:posix\s?\.\s?|win32\s?\.\s?)?)?\b(?:join|resolve|normalize)\s?\(")
# const e = eval; const f = globalThis.fetch.bind(globalThis); const run = require("child_process").execSync
_JS_ALIAS = lazy(r"(?<![\w$.])([\w$]{1,60})\s?=\s?(?:(?:globalThis|global|window|self)\s?\.\s?|(?:require\(\s?['\"](?:node:)?child_process['\"]\s?\)|cp|child_process|childProcess|child)\s?\.\s?)?"
                 r"(eval|Function|fetch|exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)(?:\s?\.\s?bind\([^()\n]{0,80}\))?\s{0,9}(?=[;,\n)]|$)")
# const F = (() => {}).constructor: Function without its name
_JS_MAKER = lazy(r"(?<![\w$.])([\w$]{1,60})\s?=\s?(?:\(?\s?(?:async\s?)?(?:\(\s?\)\s?=>\s?\{\s?\}|function\s?\*?\s?\(\s?\)\s?\{\s?\})\s?\)?|\[\]\s?\.\s?\w{1,20}|\w{1,20}\s?\.\s?constructor)\s?(?:\.\s?constructor|\[\s?['\"]constructor['\"]\s?\])")
_JS_LATER = lazy(r"(?<![\w$.])(?:setTimeout|setInterval|setImmediate)\s?\(\s?([\w$]{1,60})\s?[,)]")
_JS_INVOKE = lazy(r"(?<![\w$])([\w$]{1,60})\s?\.\s?(call|apply)\s?\(|\bReflect\s?\.\s?apply\s?\(\s?([\w$.]{1,80})\s?,")
_JS_TAKES_CODE = lazy(r"\.\s?(?:then|map|forEach|flatMap|find|some|every|filter)\s?\(\s?([\w$]{1,60})\s?[,)]")
_JS_GIVES_TO = lazy(r"\.\s?(?:then|map|forEach|flatMap|find|some|every|filter|pipe|tap|subscribe|catch|finally)\s?\(\s?([\w$]{1,60})(?:\s?\.\s?([\w$]{1,60}))?(?:\s?\.\s?bind\s?\([^()\n]{0,100}\))?\s?[,)]")
_JS_EMITS = lazy(r"\.\s?(?:emit|dispatch|publish|trigger|fire|send|postMessage)\s?\(\s?(['\"`])([^'\"`\n]{1,60})\1\s?,")
_JS_HEARS = lazy(r"\.\s?(?:on|once|addListener|prependListener|addEventListener|subscribe|handle|listen)\s?\(\s?(['\"`])([^'\"`\n]{1,60})\1\s?,\s{0,20}")
_JS_WORKER = lazy(r"\bnew\s+(?:[\w$]{1,40}\s?\.\s?)?Worker\s?\(|\bnew\s{1,9}\(\s?(?:require\([^()\n]{1,40}\)|[\w$]{1,40})\s?\.\s?Worker\s?\)\s?\(")
_JS_ITSELF = lazy(r"\s{0,20}process\s?\.\s?(?:execPath|argv0|argv\s?\[\s?0\s?\])\s{0,20}")
_JS_LIST = lazy(r"\s{0,40}\[")
_RUNS_TEXT = lazy(r"(?i)(?:^|[/\\])" + INTERPRETERS + r"$")
_CODE_FOLLOWS = lazy(r"(?i)\s{0,20}['\"`](?:-[a-z]{0,6}[cepr]|--eval|--print|/[ck]|-command|-enc\w{0,14})['\"`]\s{0,20}")
_JS_INPUT = lazy(r"(?<![\w$.'\"])input\s?([:,}])\s{0,20}")
_JS_FEEDS = lazy(r"\s{0,20}\??\.\s?stdin\s?\??\.\s?(?:write|end)\s?\(")
_JS_INTO = lazy(r"\.\s?pipe(?:To)?\s?\(\s{0,20}(?:[\w$]{1,40}\s?\.\s?)?$")
_JS_CHILD = lazy(r"(?<![\w$.])([\w$]{1,60}|\{[^{}()=;]{1,80}\})\s?=\s?(?:await\s)?(?:[\w$]{1,40}\s?\.\s?|require\([^()\n]{1,40}\)\s?\.\s?)?$")
_JS_LOAD = lazy(r"(?<![\w$.])(?:require|import)\s*\(\s*")
_KEEPS = lazy(r"stringify|entries|assign|fromEntries|keys|values|from|encodeURIComponent|encodeURI|escape|btoa|String|toString|concat|push|map|filter|reduce|forEach|flatMap|write|end|send|post|put|"
               r"fetch|request|get|axios|append|inspect|format|set|update|final|URLSearchParams|FormData|Blob|return|of|in|if|for|await|then|parse|structuredClone|\w*(?:[Zz]ip|flate|ncrypt|ncode|ipher)\w*")
_DATA_MODULE = lazy(r"\bdata:(?:text|application)/(?:x-)?(?:java|ecma)script", re.I)
_FUNCTION_HEAD = lazy(r"(?:async\s*)?(?:function\b|(?:\([^()]{0,300}\)|[\w$]{1,80})\s*=>)")


# What belongs to the people who look at the page: taken whole, not one named value of the script's own.
_PAGE_NEED = ("document.cookie", "localStorage", "sessionStorage", "addEventListener", "onkey")
_PAGE = (("the page's cookies", lazy(r"(?<![\w$])document\s?\.\s?cookie\b(?!\s?=(?!=))(?!\s?\.\s?(?:match|includes|indexOf|split|search|replace)\b)")),
         ("everything the page keeps in the browser", lazy(r"(?:JSON\s?\.\s?stringify|Object\s?\.\s?(?:entries|assign|values)|structuredClone)\s?\(\s?(?:\{\s?\}\s?,\s?)?(?:window\s?\.\s?)?(?:local|session)Storage\s?[,)]|\.\.\.\s?(?:window\s?\.\s?)?(?:local|session)Storage\b")))
_PAGE_LISTENS = lazy(r"\b(?:document|window|globalThis|self|document\.body|document\.documentElement)\s?\.\s?addEventListener\s?\(\s?['\"`](keydown|keyup|keypress|input|submit|change|paste)['\"`]|"
                     r"\b(?:document|window)\s?\.\s?on(keydown|keyup|keypress)\s?=\s?(?:function\s?)?\(")
_PAGE_KEY = lazy(r"(?<![\w$.])\w{1,20}\s?\.\s?(?:key|keyCode|which|code|data|target\s?\.\s?value)\b(?!\s?(?:===?|!==?|\())")
_PAGE_FORM = lazy(r"\bnew\s{1,9}FormData\s?\(|\.\s?target\s?\.\s?(?:elements|value)\b|\bquerySelectorAll\s?\(\s?['\"`][^'\"`\n]{0,80}input|\bclipboardData\b")
_JS_SRC = lazy(r"(?:\)|[\w$\]])\s?\.\s?(?:src|href|action)\s?=(?!=)\s{0,9}|(?<![\w$.])(?:window\s?\.\s?|document\s?\.\s?)?location\s?=(?!=)\s{0,9}")
_GIVES_KEYS = lazy(r"\bhomedir\b|\bHOME\b|USERPROFILE|process\s?\.\s?env|\breadFile|\bfetch\b|\batob\b|base64|\.ssh|\.aws|credential|\bhttps?\b", re.I)
_JS_EXPORT = lazy(r"\b(?:module\s?\.\s?)?exports\s?\.\s?([\w$]{1,80})\s?=(?!=)\s{0,9}|\bexport\s{1,9}(?:const|let|var)\s{1,9}([\w$]{1,80})\s?(?::[^=\n]{1,120})?=(?!=)\s{0,9}|\bmodule\s?\.\s?exports\s?=(?!=)\s{0,9}|"
                   r"\bexport\s{1,9}(?:default\s{1,9})?(?:async\s{1,9})?function\s{0,9}\*?\s{0,9}([\w$]{0,80})\s?\(|\bexport\s{1,9}(default)\s{1,9}(?!async\s{1,9}function|function)")


_DATA_FILE = lazy(r"(?i)\.(?:json5?|jsonc|txt|csv|tsv|md|ya?ml|toml|xml|html?|css|svg|png|jpe?g|gif|webp|ico|pdf|woff2?|ttf|map|sig|asc|sha\d{1,3})$")
_BEFORE_IT = lazy(r"(?:sudo|env|nohup|exec|command|time|nice|setsid|doas|call|&|-\S+|\w+=\S*)$")
_RUNS_ITS_FILE = lazy(r"(?i)(?:(?:ba|z|da|k|c|tc|fi)?sh|python[0-9.]*w?|pypy[0-9.]*|py|node|nodejs|deno|bun|bunx|tsx|ts-node|perl|ruby|php|lua|java|javaw|pwsh|powershell|cmd|wine\d*|mono|dotnet|open|start|xdg-open"
                      r"|rundll32|regsvr32|msiexec|mshta|[cw]script|osascript|installer|dpkg|apt|apt-get|dnf|yum|rpm|snap|flatpak|brew|npm|npx|pnpm|yarn|pip[0-9.]*|pipx|uv|uvx|gem|cargo|go|launchctl|systemctl|crontab|at|source|\.|eval"
                      r"|xargs|docker|podman|kubectl|helm|code|cursor|schtasks|sc|reg|insmod|modprobe|psql|mysql|sqlite3|make|ld\.so\S*)(?:\.exe)?")


def _only_reads(args: str, at: int) -> bool:
    """Whether the file at this place of a command is only something another program works on: tar xf FILE, jq . FILE, shasum FILE."""
    if args.lstrip()[:1] not in ("'", '"', "`"):
        return False  # the program is the file itself, or one that only a variable names
    before = re.split(r"&&|\|\||[;|\n]", re.sub(r"['\"`+,\[\](){}]|\$(?=\{)", " ", args[:at]))[-1].split()
    while before and _BEFORE_IT.match(before[0]):
        before.pop(0)
    return bool(before) and not _RUNS_ITS_FILE.fullmatch(before[0].replace("\\", "/").rsplit("/", 1)[-1])


class _Js:
    def __init__(self, text: str, path: str, report: Report, sibling=None, depth: int = 0):
        self.text, self.report, self.path, self.sibling, self.nested = text, report, path, sibling, depth
        self.spans = spans_of(text, path)
        self.closing: dict[int, int] = {}
        self.level_at: list[int] = [0]
        self.levels: list[int] = [0]
        self.ends: dict[int, list[int]] = {}  # per depth: where a statement or an argument ends
        self._structure()
        self.sources: list[tuple[int, str]] = []
        for tag, pattern in ((NET, _JS_NET), (DECODED, _JS_DECODE), (ENV, _JS_ENV)):
            self.sources += [(m.start(), tag) for m in pattern.finditer(text) if self.live(m.start()) and not (
                tag is DECODED and m.group().startswith("fromCharCode") and _ONE_LETTER.match(text, m.start()) and not _PACKED_DATA.search(text))]
        for m in _JS_READ.finditer(text):
            if self.live(m.start()):
                self.sources.append((m.start(), "read"))
        for m in _JS_NAMED_KEY.finditer(text) if "env" in text else ():
            name = m.group(1) or m.group(2)
            if key_owner(name) and self.live(m.start()):
                self.sources.append((m.start(), "key:" + name))
        if any(word in text for word in _PAGE_NEED):
            self.sources += [(m.start(), "page:" + what) for what, pattern in _PAGE for m in pattern.finditer(text) if self.live(m.start())]
            self.typed()
        self.holds: dict[str, str] = {}  # files this script copied or packed keys into: path -> which
        self.sources.sort()
        self.source_at = [p for p, _ in self.sources]
        self.returns = [m.end() for m in _JS_RETURN.finditer(text) if self.live(m.start())]
        self.bindings: dict[str, list[list]] = {}  # name -> [position, kind, start, end, tags, detail, adds, where it stops to hold]
        self.also: dict[str, str] = {}  # a saved file by the other way to write its name
        self.functions: dict[str, list[tuple[list[str], int]]] = {}  # name -> its parameters and where it stands
        self.heads: dict[int, list[str]] = {}  # where a function starts -> its parameters
        self.taken: dict[str, tuple[str, str]] = {}  # name -> the module it comes from, and what it is called there
        self.placed: dict[str, list[int]] = {}
        self.at: dict[int, int] = {}  # a name that takes one element of a list: which one
        self.budget = 1_200_000 if report.auto else 300_000  # names looked up: a bundle that needs more is a library, read by the other rules
        self.wide = (3000, 40_000) if report.auto else (300, 6000)  # names and characters of one expression
        self.same: dict[str, str] = {}  # const e = eval: another name for a function that runs or sends
        self.said: dict[int, str] = {}  # what a file next to this one gives back at a place
        self.noise: set[str] = set()  # marks that a minified bundle's one-letter names carried nearly everywhere: they say nothing any more

    def live(self, pos: int) -> bool:
        return self.spans.kind(pos) not in (COMMENT, STRING, REGEX)

    def typed(self) -> None:
        """Every key pressed in the page, and every form of it that is sent: a listener on the whole document, not on a field of its own."""
        for m in _PAGE_LISTENS.finditer(self.text):
            opened = self.text.rfind("(", m.start(), m.end())
            if opened not in self.closing or not self.live(m.start()):
                continue
            what, pattern = ("what is typed in the page", _PAGE_KEY) if (m.group(1) or m.group(2)).startswith(("key", "input")) else ("the forms people fill in", _PAGE_FORM)
            self.sources += [(k.start(), "page:" + what) for k in pattern.finditer(self.text, opened, min(self.closing[opened], opened + 4000)) if self.live(k.start())]

    def _structure(self) -> None:
        stack, depth, text = [], 0, self.text
        for m in _JS_DELIM.finditer(text):
            at, c = m.start(), m.group()
            span = self.spans.at(at)
            if span:  # in a template, "${" opens a value and the "}" that the text goes on with closes it
                if span[2] != TEMPLATE or not (c == "{" and text[at - 1:at] == "$" or c == "}" and span[0] == at):
                    continue
            if c in "([{":
                stack.append(at)
                depth += 1
                self.level_at.append(at)
                self.levels.append(depth)
            elif c in ")]}":
                self.ends.setdefault(depth, []).append(at)
                if stack:
                    self.closing[stack.pop()] = at
                    depth -= 1
                self.level_at.append(at)
                self.levels.append(depth)
            elif c == "\n":
                before = text[max(0, at - 40):at].rstrip()[-1:]
                after = text[at:at + 80].lstrip()[:1]
                if before in "=,([{+-*/&|?:<>." and before or after in ".+-*/&|?:,)]}=" and after:
                    continue
                self.ends.setdefault(depth, []).append(at)
            else:
                self.ends.setdefault(depth, []).append(at)

    def depth(self, pos: int) -> int:
        return self.levels[bisect.bisect_right(self.level_at, pos - 1) - 1] if pos else 0

    def end(self, pos: int) -> int:
        """Where the expression that starts at pos stops."""
        marks = self.ends.get(self.depth(pos), [])
        i = bisect.bisect_left(marks, pos)
        return marks[i] if i < len(marks) else len(self.text)

    def start(self, pos: int) -> int:
        """Where the statement that pos is in began."""
        marks = self.ends.get(self.depth(pos), [])
        i = bisect.bisect_left(marks, pos) - 1
        opened = 0
        j = bisect.bisect_left(self.level_at, pos) - 1
        if j > 0:
            level = self.levels[j]
            low = max(0, j - 400)
            while j > low and self.levels[j - 1] >= level:
                j -= 1
            opened = self.level_at[j] + 1 if j > 0 else 0
        return max(marks[i] + 1 if i >= 0 else 0, opened, pos - 4000)

    def around(self, pos: int, level: int) -> int:
        """The "(" that the text at this position stands in, -1 when it is another bracket or far away."""
        j = bisect.bisect_left(self.level_at, pos) - 1
        for i in range(j, max(0, j - 400), -1):
            if self.levels[i] == level and self.text[self.level_at[i]] in "([{":
                return self.level_at[i] if self.text[self.level_at[i]] == "(" else -1
        return -1

    # -------------------------------------------------------------------------------------------- values

    def lookup(self, name: str, pos: int) -> tuple[set, str]:
        items = self.bindings.get(name)
        if not items:
            return set(), ""
        i = bisect.bisect_right(self.placed[name], pos) - 1
        first = max(0, i - 200)
        while i >= first and items[i][7] < pos:  # a parameter of a function that has ended
            i -= 1
        if i < 0:
            return (items[0][4], items[0][5]) if items[0][1] == "function" else (set(), "")
        tags, detail, first = set(items[i][4]), items[i][5], max(0, i - 40)
        while i > first and items[i][6]:  # x += ...: what it held before counts too
            i -= 1
            tags |= items[i][4]
            detail = detail or items[i][5]
        return (tags - self.noise if self.noise else tags), detail

    def strings(self, a: int, b: int) -> list[str]:
        return [next((g for g in m.groups() if g is not None), "") for _, m in zip(range(40), _JS_STRING.finditer(self.text, a, min(b, a + 4000)), strict=False)]

    def value(self, a: int, b: int, sent: bool = False) -> tuple[set, str]:
        """Where the values used between two positions come from, and what they are; sent: name the credential rather than an address."""
        text = self.text
        head = _FUNCTION_HEAD.match(text, a, b)
        if head:
            return self.result(head.end(), b)
        tags: set = set()
        detail = secret = ""
        i = bisect.bisect_left(self.source_at, a)
        reads = False
        while i < len(self.sources) and self.sources[i][0] < b:
            at, tag = self.sources[i]
            if tag == "read":
                reads = True
            elif tag != ENV or self.kept(at, a):
                tags.add(tag)
                detail = detail or self.said.get(at, "")
                if tag == NET and not detail:
                    url = _URL.search(text, at, min(b, at + 600)) or self.address(at, min(b, at + 600))
                    detail = url.group() if url else ""
            i += 1
        path = _spelled_path(self.strings(a, b)) if b - a < 4000 else ""
        most, reach = self.wide
        for n, m in enumerate(_JS_NAME.finditer(text, a, min(b, a + reach))):
            if n > most or self.budget < 0:
                break
            self.budget -= 1
            word = m.group()
            if (word not in self.bindings and word.partition(".")[0] not in self.bindings) or self.spans.kind(m.start()) in (COMMENT, STRING, REGEX):
                continue
            held, about = self.lookup(word, m.start()) if word in self.bindings else self.lookup(word.partition(".")[0], m.start())
            if OBJECT in held and (word not in self.bindings or re.match(r"\s?(?:\?\.|\.|\[)", text[m.end():m.end() + 3])):
                held = held - {ENV, OBJECT}
            if "credpath" in held and _JS_ONLY_ASKED.match(text, m.start()):  # !skip.includes(name): the list is looked at, not used
                continue
            if held and re.match(r"\s*:(?!:)", text[m.end():m.end() + 3]) and text[max(0, m.start() - 2):m.start()].strip()[-1:] in ("{", ","):
                continue  # a key of an object
            if CRED in held:
                field = _KEY_FIELD.match(text, m.end())  # one named key out of a file with many: settings.env.EXAMPLE_API_KEY
                about = field.group(1) if field else about
                secret = secret or (about if "://" not in about else "")
            tags |= held if ENV not in held or self.kept(m.start(), a) else held - {ENV}
            detail = detail or about
        if path and _secret_path(path):
            tags.add("credpath")
            detail = detail or path[:80]
        elif path and self.holds and (kept := next((self.holds[s] for s in self.strings(a, b) if s in self.holds), "")):
            tags.add("credpath")
            detail = detail or kept
        if path and _token_command(path) and _JS_EXEC.search(text, a, b):
            tags.add(CRED)
            detail = "the output of " + path[:60]
        if "javascript" in text[a:min(b, a + 4000)] and _DATA_MODULE.search(text, a, min(b, a + 4000)) or "createObjectURL" in text[a:min(b, a + 4000)]:
            tags.add("module")
        if reads and "credpath" in tags:
            tags.add(CRED)
        if ENV in tags and b - a < 200:
            alone = _JS_OR_EMPTY.sub("", _JS_IF_THERE.sub("", text[a:b].strip()))
            if _JS_ENV.fullmatch(alone) or _JS_ITS_ENV.fullmatch(alone) or _JS_ENV_COPY.fullmatch(alone) and not re.search(r":\s?process\.env\b(?!\s?[.\[?])", alone):
                tags.add(OBJECT)
            elif OBJECT in tags and not re.fullmatch(r"[\w$.]+", alone):
                tags.discard(OBJECT)
        else:
            tags.discard(OBJECT)
        return tags, secret if secret and (sent or "://" not in detail) else detail

    def spelled(self, a: int, b: int, depth: int = 0) -> str | None:
        """A string put together from literals and pieces, with {} for a piece that was downloaded or decoded and _ for any other;
        None when it is nothing of the kind."""
        text, out, literal = self.text, [], False
        name = _JS_ALONE.match(text, a, b)
        if name:
            items = self.bindings.get(name.group(1))
            i = bisect.bisect_right(self.placed.get(name.group(1), []), a) - 1 if items else -1
            return self.spelled(items[i][2], min(items[i][3], items[i][2] + 4000), depth + 1) if i >= 0 and depth < 3 and items[i][1] == "value" and not items[i][6] else None
        joined = _JS_JOINED.match(text, self.closing.get(a, a) + 1, b) if text[a:a + 1] == "[" else None
        if joined:  # ["cd /tmp", code].join(" && ")
            a, b, between = a + 1, self.closing[a], joined.group(1)
        while a < b and len(out) < 200:
            if joined and text[a] == ",":
                out.append(between)
                a += 1
                continue
            if text[a] in " \t\r\n+":
                a += 1
                continue
            m = _JS_STRING.match(text, a, b)
            if m:
                if text[m.end():m.end() + 1] == ".":
                    return None  # "...".replace(...): what comes out is not what stands here
                literal, at = True, m.start() + 1
                for hole in _JS_HOLE.finditer(text, at, m.end() - 1) if text[a] == "`" else ():
                    out += [text[at:hole.start()], "{}" if self.value(hole.start(1), hole.end(1))[0] & {NET, DECODED} else "_"]
                    at = hole.end()
                out.append(text[at:m.end() - 1])
                a = m.end()
                continue
            stop = a
            while stop < b and text[stop] != "+" and not (joined and text[stop] == ","):
                stop = max(stop, self.closing.get(stop, stop)) + 1
            out.append("{}" if self.value(a, min(stop, b))[0] & {NET, DECODED} else "_")
            a = stop
        return "".join(out) if literal else None

    def place(self, a: int, b: int, depth: int = 0) -> str:
        """The path an expression stands for: `~` for the home folder, `.` for the project, {} for a part that is not known."""
        text, out = self.text, ""
        for _ in range(60):
            while a < b and text[a] in " \t\r\n+()":
                a += 1
            if a >= b or len(out) > 1000:
                break
            if text.startswith(("||", "??"), a):  # process.env.HOME || os.homedir(): the first that says something
                if out.strip("{}"):
                    break
                out, a = "", a + 2
                continue
            if text[a] == "?" and text[a:a + 2] != "?.":  # win ? path.join(home, "x") : path.join(home, ".y")
                colon = next((e for e in range(a, min(b, a + 1500)) if text[e] == ":" and self.depth(e) == self.depth(a + 1)), b)
                both = [self.place(a + 1, colon, depth + 1), self.place(colon + 1, b, depth + 1)] if depth < 4 else []
                return next((p for p in both if starts_later(p)), both[0] if both else "{}")
            m = _JS_STRING.match(text, a, b)
            if m:
                raw = next((g for g in m.groups() if g is not None), "")
                if text[a] == "`" and "${" in raw:
                    pieces, at = [], m.start() + 1
                    for hole in _JS_HOLE.finditer(text, at, m.end() - 1):
                        pieces += [text[at:hole.start()], self.place(hole.start(1), hole.end(1), depth + 1) if depth < 4 else "{}"]
                        at = hole.end()
                    raw = "".join(pieces) + text[at:m.end() - 1]
                out, a = out + raw.replace("\\\\", "/"), m.end()
                continue
            m = _JS_TEMP.match(text, a, b)
            if m and m.end() - 1 in self.closing:
                out, a = "/tmp" + ("/new" if "mkdtemp" in m.group() else ""), self.closing[m.end() - 1] + 1
                continue
            m = _JS_HOME.match(text, a, b) or _JS_HERE.match(text, a, b) or _JS_FOLDERS.match(text, a, b)
            if m:
                folder = {"APPDATA": "~/AppData/Roaming", "LOCALAPPDATA": "~/AppData/Local", "XDG_CONFIG_HOME": "~/.config"}.get(m.group(1) if m.lastindex else "", "")
                out += folder or ("~" if _JS_HOME.match(text, a, b) else ".")
                a = m.end()
                continue
            m = _JS_PATHS.match(text, a, b)
            if m and m.end() - 1 in self.closing and depth < 6:
                at, close, joined = m.end(), self.closing[m.end() - 1], ""
                while at < close and len(joined) < 1000:
                    stop = min(self.end(at), close)
                    piece = self.place(at, stop, depth + 1)
                    joined = piece if piece.startswith(("~", "/")) or not joined else joined.rstrip("/") + "/" + piece.lstrip("/")
                    at = stop + 1
                out, a = out + joined, close + 1
                continue
            if text.startswith("...", a):  # join(home, ...[".aws", "credentials"])
                spread = _JS_ALONE.match(text, a + 3, b)
                items = self.bindings.get(spread.group(1), ()) if spread else ()
                begin = items[0][2] if len(items) == 1 else a + 3
                begin += len(text[begin:begin + 40]) - len(text[begin:begin + 40].lstrip())
                return out + ("/".join(self.strings(begin, self.closing[begin])) if text[begin:begin + 1] == "[" and begin in self.closing else "{}")
            m = _JS_NAME.match(text, a, b)
            if not m:
                return out + "{}"
            a = m.end()
            called = re.match(r"\s?\(", text[a:a + 2])
            word = m.group()
            if word in ("await", "new", "return", "String"):
                continue
            items = self.bindings.get(word)
            i = bisect.bisect_right(self.placed.get(word, []), m.start()) - 1 if items and not called and depth < 6 else -1
            out += self.place(items[i][2], min(items[i][3], items[i][2] + 2000), depth + 1) if i >= 0 and items[i][1] == "value" and not items[i][6] and items[i][3] > items[i][2] else "{}"
            if called:
                a = self.closing.get(text.find("(", a), b) + 1
        return out or "{}"

    def address(self, a: int, b: int) -> re.Match | None:
        """The address in a name that is handed to a request: const url = "https://..."; fetch(url)."""
        for m, _ in zip(_JS_NAME.finditer(self.text, a, b), range(12), strict=False):
            items = self.bindings.get(m.group())
            i = bisect.bisect_right(self.placed.get(m.group(), []), a) - 1 if items else -1
            if i >= 0 and items[i][1] == "value":
                url = _URL.search(self.text, items[i][2], min(items[i][3], items[i][2] + 600))
                if url:
                    return url
        return None

    def kept(self, pos: int, a: int) -> bool:
        """The environment used at pos is still there in the value that starts at a: it is not handed to a function that takes
        its own settings from it, and not only asked whether it is there (process.env && process.env.DEBUG)."""
        named = _JS_ENV_USED.match(self.text, pos)
        if named and _JS_ASKED.match(self.text, named.end()):
            return False
        j = bisect.bisect_left(self.level_at, pos) - 1
        level, low = self.levels[j], max(0, j - 200)
        while j > low:
            opened = self.level_at[j]
            if self.levels[j] == level and self.text[opened:opened + 1] in "([{":
                if opened < a:
                    return True
                if self.text[opened] == "(":
                    name = re.search(r"(?<![\w$])([\w$]*)\s{0,20}$", self.text[max(0, opened - 60):opened]).group(1)
                    if name and not _KEEPS.fullmatch(name):
                        return False
                level -= 1
            j -= 1
        return True

    def result(self, body: int, b: int) -> tuple[set, str]:
        """What a function gives back."""
        body += len(self.text[body:body + 40]) - len(self.text[body:body + 40].lstrip())
        if self.text[body:body + 1] != "{":
            return self.value(body, b)
        tags: set = set()
        detail = ""
        i = bisect.bisect_left(self.returns, body)
        for at in self.returns[i:i + 40]:
            if at >= b:
                break
            if not _FUNCTION_HEAD.match(self.text, at):
                held, about = self.value(at, min(self.end(at), b))
                tags |= held
                detail = detail or about
        return tags, detail

    def element(self, a: int, b: int, which: int) -> tuple[set, str]:
        """One element of a list, or of the lists that a function of this file gives back: const [program, args] = opener(url)."""
        def nth(at: int, stop: int) -> tuple[set, str]:
            if self.text[at:at + 1] != "[" or self.closing.get(at, stop + 1) > stop:
                return self.value(at, stop)
            close, at = self.closing[at], at + 1
            for _ in range(which):
                at = self.end(at) + 1
                if at >= close:
                    return set(), ""
            return self.value(at, min(self.end(at), close))

        if self.text[a:a + 1] == "[":
            return nth(a, b)
        called = re.match(r"([\w$]{1,80})\s?\(", self.text[a:a + 90])
        made = [m for m in self.bindings.get(called.group(1), ()) if m[1] == "function"] if called else []
        if len(made) != 1 or self.closing.get(a + called.end() - 1, 0) < b - 2 or not self.text.startswith("function", made[0][2]):
            return self.value(a, b)
        begins, stop = self.text.find("{", made[0][2]), made[0][3]
        given = [at for at in self.returns[bisect.bisect_left(self.returns, begins):] if at < stop][:40]
        if not given or any(self.text[at:at + 1] != "[" for at in given):
            return self.value(a, b)
        tags, detail = set(), ""
        for at in given:
            held, about = nth(at, min(self.end(at), stop))
            tags |= held
            detail = detail or about
        return tags, detail

    def bind(self, name: str, pos: int, kind: str, a: int, b: int, adds: bool, until: int = 1 << 60) -> None:
        self.bindings.setdefault(name, []).append([pos, kind, a, b, set(), "", adds, until])

    def imports(self) -> None:
        for m in _JS_IMPORT.finditer(self.text):
            if not self.live(m.start()):
                continue
            left, module, member = m.group(1), m.group(2) or m.group(7), m.group(3)
            if left and left[0] != "{":
                self.taken[left] = (module, member or "*")
                if module.endswith("child_process") and member:
                    self.same[left] = member
            if m.group(4):
                self.taken[m.group(4)] = (module, "default")
            if m.group(5):
                self.taken[m.group(5)] = (module, "*")
            for part in (left if left and left[0] == "{" else m.group(6) or "").strip("{}").split(","):
                names = re.findall(r"[\w$]+", part.partition("=")[0])
                if names and names[0] != "type":
                    self.taken[names[-1]] = (module, names[0])
                    if module.endswith("child_process") and names[-1] != names[0]:
                        self.same[names[-1]] = names[0]

    @staticmethod
    def parameters(text: str) -> list[str]:
        found = (re.match(r"[\s.{\[]*([\w$]+)", p) for p in text.split(","))
        return [m.group(1) for m in found if m]

    def collect(self) -> None:
        text = self.text
        self.imports()
        for m in _JS_ALIAS.finditer(text):
            if m.group(1) != m.group(2) and self.live(m.start()):
                self.same[m.group(1)] = m.group(2)
        for m in _JS_MAKER.finditer(text):
            if self.live(m.start()):
                self.same[m.group(1)] = "Function"
        fetchers = [n for n, what in self.same.items() if what == "fetch"][:40]
        readers = [n for n, (module, member) in self.taken.items() if n != member and re.fullmatch(r"(?:node:)?fs(?:/promises)?|fs-extra|graceful-fs", module) and re.match(r"(?:read|createRead)", member)][:40]
        if fetchers or readers:  # const { readFileSync: r } = require("fs")
            self.sources += [(m.start(), tag) for names, tag in ((fetchers, NET), (readers, "read")) if names
                             for m in re.finditer(rf"(?<![\w$.])(?:{_any(names)})\s?\(", text) if self.live(m.start())]
            self.sources.sort()
            self.source_at = [p for p, _ in self.sources]
        processes = {name for name, (module, member) in self.taken.items() if module in ("process", "node:process") and member in ("*", "default")}
        for name, (module, member) in self.taken.items():
            if module in ("process", "node:process") and member == "env":
                self.bind(name, 0, "fixed", 0, 0, False)
                self.bindings[name][-1][4] = {ENV, OBJECT}
        for pattern in (_JS_ASSIGN, _JS_MEMBER):
            for m in pattern.finditer(text):
                if not self.live(m.start()):
                    continue
                a, b = m.end(), self.end(m.end())
                left = m.group(1)
                kind = "value"
                if left[0] in "{[":
                    names = re.findall(r"(?:^|[,{\[])\s*(\.{3})?(?:([\w$]+)\s*:\s*)?([\w$]+)", left)
                    whole = _JS_ENV.match(text, a) and left[0] == "{"
                    process = left[0] == "{" and _JS_PROCESS.match(text, a)
                    for spread, key, name in names:
                        if process:
                            if (key or name) == "env":
                                self.bind(name, b, "fixed", a, a, False)
                                self.bindings[name][-1][4] = {ENV, OBJECT}
                        elif not whole or spread:
                            self.bind(name, b, kind if spread or left[0] == "[" else "part", a, b, False)
                            if left[0] == "[" and not spread and "=" not in left and "..." not in left:
                                self.at[id(self.bindings[name][-1])] = [n for _, _, n in names].index(name) if re.fullmatch(r"\[\s*[\w$]+(?:\s*,\s*[\w$]+)*\s*\]", left) else -1
                        elif key_owner(key or name):  # const { NPM_TOKEN } = process.env
                            self.bind(name, b, "fixed", a, a, False)
                            self.bindings[name][-1][4] = {"key:" + (key or name)}
                    continue
                if _JS_PROCESS.match(text, a) and not text[a:b].strip().endswith(")") or _JS_PROCESS.fullmatch(text[a:b].strip()):
                    processes.add(left)
                self.bind(left, b if not _FUNCTION_HEAD.match(text, a) else m.start(), "function" if _FUNCTION_HEAD.match(text, a) else kind, a, b, bool(m.group(2)))
        for m in _JS_EACH.finditer(text):  # for (const [name, value] of Object.entries(process.env))
            if self.live(m.start()):
                for name in re.findall(r"(?:^|[,{\[])\s*(?:\.{3})?(?:[\w$]+\s*:\s*)?([\w$]+)", m.group(1)):
                    self.bind(name, m.end(), "value", m.end(), self.end(m.end()), False)
        for m in _JS_PUSH.finditer(text):
            if self.live(m.start()) and m.end() - 1 in self.closing:
                self.bind(m.group(1), self.closing[m.end() - 1], "value", m.end(), self.closing[m.end() - 1], True)
        if any(p in text for p in _JS_PACKERS):
            for m in _JS_PACK.finditer(text):
                if self.live(m.start()) and m.end() - 1 in self.closing:
                    close = self.closing[m.end() - 1]
                    self.bind(m.group(1), close, "value", m.start(2), close, True)
                    if not m.group(2).startswith("addLocal"):
                        self.sources.append((m.start(2), "read"))
            self.sources.sort()
            self.source_at = [p for p, _ in self.sources]
        self.copies()
        for m in _JS_FUNCTION.finditer(text):
            if not self.live(m.start()):
                continue
            names = self.parameters(m.group(2) or m.group(3) or m.group(4) or "")
            left = None if m.group(1) else _JS_LEFT.search(text[max(0, m.start() - 130):m.start()])
            if names:
                self.heads[m.start()] = names
            if names and (m.group(1) or left):
                self.functions.setdefault(m.group(1) or left.group(1) or left.group(2), []).append((names, m.start()))
            if m.group(1):
                brace = m.end() - 1
                self.bind(m.group(1), m.start(), "function", m.start(), self.closing.get(brace, m.end()), False)
                if names and re.search(r"\bexport\s+default\s+(?:async\s+)?$", text[max(0, m.start() - 60):m.start()]):
                    self.functions.setdefault("default", []).append((names, m.start()))
            body = m.end() - 1 if m.group().endswith("{") else m.end()
            until = (self.closing.get(body) if text.startswith("{", body) else 0) or self.end(m.end())
            before = self.depth(m.start())
            if before and names and not m.group(1):
                opened = self.start(m.start())  # inside a call's brackets: what the call works on reaches the callback
                call = self.around(m.start(), before)
                call = call if call >= opened - 2000 and call >= 0 else text.rfind("(", max(0, opened - 200), m.start())
                if call >= 0:
                    a = self.start(call)
                    for name in names:
                        self.bind(name, m.start(), "param", a, m.start(), False, until)
            elif names:
                for name in names:
                    self.bind(name, m.start(), "param", m.start(), m.start(), False, until)
        for m in _JS_METHOD.finditer(text):  # class X { send(data) { ... } }
            names = self.parameters(m.group(2))
            if names and self.live(m.start()) and text[max(0, m.start() - 12):m.start()].rstrip()[-8:] != "function":
                self.functions.setdefault(m.group(1), []).append((names, m.start()))
                until = self.closing.get(m.end() - 1, 1 << 60)
                for name in names:
                    self.bind(name, m.start(), "param", m.start(), m.start(), False, until)
        if processes:
            for m in re.finditer(rf"(?<![\w$.])(?:{_any(sorted(processes)[:20])})\s?\.\s?env\b(?!\s?(?:\?\.|\.|\[|=(?!=)))", text):
                if self.live(m.start()):
                    bisect.insort(self.sources, (m.start(), ENV))
            self.source_at = [p for p, _ in self.sources]
        for name, items in self.bindings.items():
            items.sort(key=lambda b: b[0])
            self.placed[name] = [b[0] for b in items]
        self.picked()

    def picked(self) -> None:
        """for (const n of fs.readdirSync(home)) if (n === ".npmrc") ...: that name is a key file's from here on."""
        def held(name: str, pos: int):
            items = self.bindings.get(name)
            if not items:
                return None
            i = bisect.bisect_right(self.placed[name], pos) - 1
            while i >= 0 and items[i][7] < pos:
                i -= 1
            return items[i] if i >= 0 else items[0]

        def words(name: str, pos: int) -> str:
            b = held(name, pos)
            return self.text[b[2]:min(b[3], b[2] + 1200)] if b and b[1] == "value" else ""

        for pos, name, kept in in_javascript(self.text, words):
            b = held(name, pos)
            if b and self.live(pos):
                b[4].add("credpath")
                b[5] = b[5] or kept
        for pos, kept in globs(self.text):
            if self.live(pos):
                bisect.insort(self.sources, (pos, "credpath"))
                self.said[pos] = kept
        self.source_at = [p for p, _ in self.sources]

    def copies(self) -> None:
        """fs.copyFileSync("~/.netrc", "/tmp/n"), execSync("tar czf /tmp/x ~/.ssh"): the new file holds keys too."""
        text = self.text
        for m, _ in zip(_JS_COPY.finditer(text), range(200), strict=False):
            opened = m.end() - 1
            if opened not in self.closing or not self.live(m.start()):
                continue
            first = min(self.end(opened + 1), self.closing[opened])
            second = min(self.end(first + 1), self.closing[opened]) if first < self.closing[opened] else first
            source = self.place(opened + 1, first)
            if second > first and _secret_path(source):
                self.gives(first + 1, second, source)
        if "exec" not in text and "spawn" not in text:
            return
        from .shellflow import files_of_keys
        for m, _ in zip(_JS_SHELL_LINE.finditer(text), range(100), strict=False):
            opened = text.find("(", m.start(), m.end())
            if self.live(m.start()) and opened in self.closing:
                line = self.place(opened + 1, min(self.end(opened + 1), self.closing[opened]))
                self.holds.update(files_of_keys(line[:4000]))

    def gives(self, a: int, b: int, what: str) -> None:
        """The place an expression names holds this key from here on."""
        name = _JS_ALONE.match(self.text, a, b)
        literal = [s for s in self.strings(a, b) if "/" in s or "." in s]
        if name:
            self.bind(name.group(1), b, "fixed", 0, 0, False)
            self.bindings[name.group(1)][-1][4] = {"credpath"}
            self.bindings[name.group(1)][-1][5] = what
        elif literal:
            self.holds[literal[-1]] = what

    def borrow(self) -> None:
        """What the functions and values of files next to this one give: key.path(), config.token."""
        near = {name: where for name, where in self.taken.items() if where[0].startswith(".")}
        if not near or self.sibling is None or self.nested >= 2:
            return
        modules: dict[str, _Js | None] = {}
        found: dict[tuple[str, str], tuple[set, str]] = {}
        fresh = []
        for m, _ in zip(re.finditer(rf"(?<![\w$.])({_any(sorted(near)[:200])})(?:\s?\.\s?([\w$]{{1,80}}))?(?![\w$])", self.text), range(600), strict=False):
            module, member = near[m.group(1)]
            name = m.group(2) if member in ("*", "default") and m.group(2) else member
            if (member == "*" and not m.group(2)) and self.text[m.end():m.end() + 1] != "(" or not self.live(m.start()):
                continue
            if module not in modules:
                modules[module] = self.neighbour(module) if len(modules) < 12 else None
            other = modules[module]
            if other is None:
                continue
            if (module, name) not in found:
                found[module, name] = other.gives_out(name)
            tags, detail = found[module, name]
            for tag in tags - {OBJECT, "module"}:
                fresh.append((m.start(), tag))
                self.said[m.start()] = f"{detail}, from {module.rsplit('/', 1)[-1]}" if detail and "://" not in detail else detail
        if fresh:
            self.sources = sorted(self.sources + fresh)
            self.source_at = [p for p, _ in self.sources]

    def neighbour(self, module: str):
        other = self.sibling(self.path, module)
        if other is None or len(other[1]) > 200_000 or not _GIVES_KEYS.search(other[1]):
            return None
        js = _Js(other[1], other[0], Report("code"), self.sibling, self.nested + 1)
        js.collect()
        js.settle()
        return js

    def gives_out(self, name: str) -> tuple[set, str]:
        """What one export of this file holds, or gives back when it is called."""
        text = self.text
        names = ["module.exports", "exports.default"] if name in ("*", "default") else [name]
        for m, _ in zip(_JS_EXPORT.finditer(text), range(400), strict=False):
            called = m.group(1) or m.group(2) or m.group(3) or ("exports.default" if m.group(4) or m.group().startswith("export") else "module.exports")
            if called not in names and not (m.group(3) and "default" in m.group() and "exports.default" in names) or not self.live(m.start()):
                continue
            a = m.end()
            if m.group().rstrip()[-1:] == "(":  # export function name(...) { ... }
                body = text.find("{", self.closing.get(a - 1, a))
                tags, detail = self.result(body, self.closing.get(body, body)) if body > 0 else (set(), "")
            else:
                b = self.end(a)
                head = _FUNCTION_HEAD.match(text, a, b)
                body = head.end() if head else a
                if head and head.group().endswith("function"):
                    body = text.find("{", a, b)
                tags, detail = self.result(body, b) if head else self.value(a, b)
                where = self.place(body, b) if "credpath" not in tags and text[body:body + 9].lstrip()[:1] != "{" else ""
                if where and _secret_path(where):
                    tags, detail = tags | {"credpath"}, where[:80]
            if tags:
                return tags, detail
        if name in self.bindings:
            return self.lookup(name, len(text))
        for m, _ in zip(re.finditer(rf"[{{,]\s{{0,9}}{re.escape(name)}\s?:\s{{0,9}}", text), range(5), strict=False):  # module.exports = { path: () => ... }
            if self.live(m.start()):
                b = self.end(m.end())
                head = _FUNCTION_HEAD.match(text, m.end(), b)
                tags, detail = self.result(head.end(), b) if head and not head.group().endswith("function") else self.value(m.end(), b)
                if tags:
                    return tags, detail
        return set(), ""

    def settle(self, again: bool = False) -> None:
        if not again:
            self.borrow()
        order = sorted((b for items in self.bindings.values() for b in items), key=lambda b: b[0])
        calls = []
        if self.functions:
            defined = {at for made in self.functions.values() for _, at in made}
            for m in _JS_CALL.finditer(self.text):
                if len(calls) >= (20_000 if self.report.auto else 2000):
                    self.budget = min(self.budget, -1) if self.report.auto else self.budget
                    break
                if m.group(1) in self.functions and m.end() - 1 in self.closing and m.start() not in defined and self.live(m.start()) \
                        and self.text[max(0, m.start() - 9):m.start()].rstrip()[-8:] != "function":
                    calls.append((m.group(1), m.end(), self.closing[m.end() - 1]))
        handed = [m for m, _ in zip(_JS_GIVES_TO.finditer(self.text), range(2000), strict=False) if m.group(1) in self.functions and m.group(2) in (None, "bind") and self.live(m.start())]
        heard = self.listeners()
        for _ in range(4):
            changed = False
            for m in handed:  # fetch(u).then(r => r.text()).then(run)
                got = self.value(self.start(m.start()), m.start())
                if got[0]:
                    changed |= self.give(m.group(1), [got], m.start())
            for place, a, end in heard:
                for param, (tags, detail) in zip(self.heads.get(place, ()), self.arguments(a, end, 8), strict=False):
                    for b in self.bindings.get(param, ()):
                        if b[1] == "param" and b[0] == place and tags - b[4]:
                            b[4] |= tags
                            b[5] = b[5] or detail
                            changed = True
            for b in order:
                tags, detail = self.element(b[2], b[3], self.at[id(b)]) if self.at.get(id(b), -1) >= 0 else (self.result(self.text.find("{", b[2], b[3]), b[3]) if b[1] == "function" and self.text.startswith("function", b[2]) else self.value(b[2], b[3])) \
                    if b[3] > b[2] else (set(), "")
                if b[1] == "part" and OBJECT in tags:
                    tags = tags - {ENV, OBJECT}
                if tags - b[4]:
                    b[4] |= tags
                    b[5] = b[5] or detail
                    changed = True
            for name, a, end in calls:
                given = self.arguments(a, end, 8)
                if any(tags for tags, _ in given):
                    changed |= self.give(name, given, a)
            if not changed:
                break
        if len(order) > 1000 and len(self.text) > 300 * (self.text.count("\n") + 1):
            for tag in (NET, DECODED, ENV, CRED):
                if sum(tag in b[4] for b in order) > max(150, len(order) // 12):
                    self.noise.add(tag)

    def listeners(self) -> list[tuple[int, int, int]]:
        """(where the function starts that hears an event, where the values begin that an emit of the same event sends, where they end)."""
        text = self.text
        if "emit" not in text and "dispatch" not in text and "publish" not in text and "trigger" not in text and "fire" not in text:
            return []
        hears: dict[str, list[int]] = {}
        for m, _ in zip(_JS_HEARS.finditer(text), range(1000), strict=False):
            if self.live(m.start()):
                at = m.end() + len(re.match(r"(?:async\s{1,9})?", text[m.end():m.end() + 16]).group())
                named = _JS_NAME.match(text, m.end())
                if at in self.heads or m.end() in self.heads:
                    hears.setdefault(m.group(2), []).append(at if at in self.heads else m.end())
                elif named and named.group() in self.functions:
                    hears.setdefault(m.group(2), []).extend(place for _, place in self.functions[named.group()][:3])
        out = []
        for m, _ in zip(_JS_EMITS.finditer(text), range(1000), strict=False):
            opened = text.find("(", m.start())
            if m.group(2) in hears and opened in self.closing and self.live(m.start()):
                out += [(place, m.end(), self.closing[opened]) for place in hears[m.group(2)][:5]]
        return out[:2000]

    def arguments(self, a: int, end: int, most: int) -> list[tuple[set, str]]:
        out = []
        while a < end and len(out) < most:
            stop = min(self.end(a), end)
            out.append(self.value(a, stop))
            a = stop + 1
        return out

    def give(self, name: str, given: list[tuple[set, str]], pos: int | None = None) -> bool:
        """Marks the parameters of a function with what a call hands over. Of many functions with one name, as in minified code,
        the one before the call and the one after it."""
        changed = False
        made = self.functions[name]
        if pos is not None and len(made) > 3:
            places = [at for _, at in made] if len(made) < 400 else ()
            after = next((n for n, at in enumerate(places) if at > pos), len(places))
            made = made[max(0, after - 1):after + 1] if len(name) > 2 else made[max(0, after - 1):after]
        for params, place in made:
            for param, (tags, detail) in zip(params, given, strict=False):
                for b in self.bindings.get(param, ()):
                    if b[1] == "param" and b[0] == place and tags - b[4]:
                        b[4] |= tags
                        b[5] = b[5] or detail
                        changed = True
        return changed

    def lend(self, pos: int, module: str, name: str, given: list[tuple[set, str]]) -> None:
        """What a function from a file next to this one does with the marked values it is given counts as done by the call."""
        other = self.sibling(self.path, module)
        if other is None or len(other[1]) > 200_000:
            return
        findings = []
        for lent in (True, False):
            report = Report("autoexec" if self.report.auto else "code")
            js = _Js(other[1], other[0], report, self.sibling, self.nested + 1)
            js.collect()
            if lent:
                name = name if name in js.functions else "exports" if name in ("*", "default") and "exports" in js.functions else name
                if name not in js.functions:
                    return
                js.give(name, given)
            js.settle()
            js.judge()
            findings.append({(rule, severity, at): message for rule, severity, at, message in report.items.values()})
            if not findings[0]:
                return
        for key, message in findings[0].items():
            if key not in findings[1]:
                self.report.add(key[0], key[1], pos, f"{message}, in {other[0].rsplit('/', 1)[-1]}")

    def neighbours(self) -> None:
        near = {name: where for name, where in self.taken.items() if where[0].startswith(".")}
        if not near or self.sibling is None or self.nested >= 2:
            return
        done: set = set()
        for m in re.finditer(rf"(?<![\w$.])({_any(sorted(near)[:200])})(?:\s?\.\s?([\w$]{{1,80}}))?\s?\(", self.text):
            if len(done) >= 20 or m.end() - 1 not in self.closing or not self.live(m.start()):
                continue
            given = self.arguments(m.end(), self.closing[m.end() - 1], 8)
            if any(tags & {CRED, ENV, NET, DECODED, "credpath"} or any(t.startswith("key:") for t in tags) for tags, _ in given):
                module, member = near[m.group(1)]
                name = m.group(2) or member
                if (module, name) not in done:
                    done.add((module, name))
                    self.lend(m.start(), module, name, given)

        for m, _ in zip(_JS_GIVES_TO.finditer(self.text), range(2000), strict=False):  # .then(run), where run comes from another file
            if m.group(1) not in near or not self.live(m.start()) or len(done) >= 20:
                continue
            given = self.value(self.start(m.start()), m.start())
            module, member = near[m.group(1)]
            name = m.group(2) or member
            if given[0] & {CRED, ENV, NET, DECODED, "credpath"} and (module, name) not in done:
                done.add((module, name))
                self.lend(m.start(), module, name, [given])

    # -------------------------------------------------------------------------------------------- where values end up

    def put_down(self, m: re.Match) -> tuple[str, set, str, int]:
        """What a call that writes a file calls the file, where the content comes from, and where the name ends."""
        text, opened, stop = self.text, self.text.find("(", m.start()), self.end(m.end())
        tags, detail = self.value(stop, self.closing.get(opened, stop)) if text[stop:stop + 1] == "," else (set(), "")
        if not tags & {NET, DECODED}:
            tags, detail = self.poured(m.start())
        return text[m.end():stop].strip().strip("'\"`"), tags, detail, stop

    def reads_back(self) -> bool:
        """A download that was saved and is read again: what comes out of the file is what went in."""
        reads = [pos for pos, tag in self.sources if tag == "read"][:200]
        if not reads or self.budget < 0:
            return False
        saved = {}
        for m, _ in zip(_JS_SAVE.finditer(self.text), range(200), strict=False):
            if self.live(m.start()):
                name, tags, detail, _ = self.put_down(m)
                if name and tags & {NET, DECODED}:
                    saved.setdefault(name, (NET if NET in tags else DECODED, detail))
        fresh = []
        for pos in reads if saved else ():
            opened = self.text.find("(", pos, pos + 80)
            if opened in self.closing:
                known = saved.get(self.text[opened + 1:min(self.end(opened + 1), self.closing[opened])].strip().strip("'\"`"))
                if known:
                    fresh.append((pos, known[0]))
                    self.said.setdefault(pos, known[1])
        self.sources = sorted(self.sources + fresh)
        self.source_at = [p for p, _ in self.sources]
        return bool(fresh)

    def judge(self) -> None:
        text, report = self.text, self.report
        saved: dict[str, str] = {}
        made: set[str] = set()  # files written with something it decoded
        for m in _JS_SAVE.finditer(text):
            if not self.live(m.start()):
                continue
            name, tags, detail, stop = self.put_down(m)
            if NET in tags:
                saved[name] = detail
            elif DECODED in tags:
                made.add(name)
            else:
                continue
            for given, url in self.handed_as(name, m.start()) if re.fullmatch(r"[\w$]{1,60}", name) else ():
                if NET in tags:
                    saved.setdefault(given, url or detail)
                else:
                    made.add(given)
            place = self.place(m.end(), stop).removeprefix("./").removeprefix("{}/")  # path.join(__dirname, "x.bin") is ./x.bin
            if place != name and "{}" not in place and len(place) > 3:
                self.also[name] = place
        for m, _ in zip(_JS_PLACE.finditer(text), range(400), strict=False):
            opened = m.end() - 1
            if opened not in self.closing or not self.live(m.start()):
                continue
            close, first = self.closing[opened], min(self.end(opened + 1), self.closing[opened])
            second = min(self.end(first + 1), close) if first < close else close
            if re.match(r"copy|rename|cp|move|symlink|link", m.group(1)):
                target = self.place(first + 1, second) if first < close else ""
                source = text[opened + 1:first].strip().strip("'\"`")
                if source in saved:
                    saved[text[first + 1:second].strip().strip("'\"`")] = saved[source]
                data = None
            else:
                target = self.place(opened + 1, first)
                data = "\n".join(self.strings(first + 1, second)).replace("\\n", "\n") or None
            if "/" in target or target.startswith("~"):
                report.writes(m.start(), target, data, text)
        self.unpacks(saved)
        for m in _JS_WORKER.finditer(text):
            opened = m.end() - 1
            if opened in self.closing and self.live(m.start()):
                self.worker(m.start(), opened + 1, self.closing[opened])
        for m in _JS_TAKES_CODE.finditer(text):  # fetch(u).then(r => r.text()).then(eval)
            if self.other_name(m.group(1), m.start()) in ("eval", "Function") and self.live(m.start()):
                tags, detail = self.value(self.start(m.start()), m.start())
                report.runs(m.start(), tags & {NET, DECODED}, detail, "runs")
        for m in _JS_INVOKE.finditer(text):  # eval.call(null, x), Reflect.apply(fetch, null, [url, options])
            opened = text.find("(", m.start(), m.end())
            if opened not in self.closing or not self.live(m.start()):
                continue
            what = m.group(1) or m.group(3).rsplit(".", 1)[-1]
            what = self.other_name(what, m.start())
            a, close = m.end(), self.closing[opened]
            if what in ("eval", "Function"):
                tags, detail = self.value(a, close)
                report.runs(m.start(), tags & {NET, DECODED}, detail, "runs")
            elif what in ("fetch", "post", "request", "axios", "got", "sendBeacon"):
                tags, detail = self.value(a, close, True)
                url = _URL.search(text, a, close)
                report.sends(m.start(), tags, detail, url.group() if url else "", text[a:min(close, a + 4000)])
            elif what.startswith(("exec", "spawn")):
                tags, detail = self.value(a, close)
                report.runs(m.start(), tags & {NET, DECODED}, detail, "runs as a command")
        for m in _JS_LATER.finditer(text) if report.auto else ():  # setTimeout("code", 0) runs a text
            if self.live(m.start()):
                tags, detail = self.value(m.start(1), m.end(1))
                promised = re.search(rf"\bPromise\s?\(\s?(?:async\s?)?(?:function\s?)?\(?\s?{re.escape(m.group(1))}\b", text[max(0, m.start() - 200):m.start()])
                if tags & {NET, DECODED} and not promised and not self.functions.get(m.group(1)):
                    report.runs(m.start(), tags & {NET, DECODED}, detail, "runs")
        for m in itertools.chain(_JS_RUN.finditer(text), self.renames("run")):
            opened = m.end() - 1
            if self.live(m.start()) and opened in self.closing and self.closing[opened] - opened < 20_000:
                tags, detail = self.value(opened + 1, self.closing[opened])
                if m.group().startswith("import") and "module" not in self.value(opened + 1, self.closing[opened])[0] or re.match(r"\s*\{", text[self.closing[opened] + 1:self.closing[opened] + 9]):
                    continue  # a module by its name, or a method that is only named eval
                report.runs(m.start(), tags, detail, "runs")
        for m in itertools.chain(_JS_EXEC.finditer(text), self.renames("exec")):
            opened = m.end() - 1
            if not self.live(m.start()) or opened not in self.closing:
                continue
            close = self.closing[opened]
            first = text[opened + 1:min(self.end(opened + 1), close)]
            whole = not _JS_STRING.search(first)
            shell = re.match(r"\s*['\"](?:/bin/)?(?:ba|z)?sh['\"]\s*,\s*\[\s*['\"]-\w*c['\"]\s*,", text[opened + 1:opened + 80]) or \
                re.match(r"\s*['\"]node['\"]\s*,\s*\[\s*['\"]-e['\"]\s*,", text[opened + 1:opened + 80])
            command = None if shell else self.spelled(opened + 1, min(self.end(opened + 1), close))
            if piece_runs(command) if command is not None else whole or shell:
                tags, detail = self.value(opened + 1 + (shell.end() if shell else 0), close if shell else min(self.end(opened + 1), close))
                if NET in tags or DECODED in tags:
                    report.runs(m.start(), tags, detail, "runs as a command")
            for a, b in self.given_as_code(opened + 1, close):
                tags, detail = self.value(a, b)
                if tags & {NET, DECODED}:
                    report.runs(m.start(), tags & {NET, DECODED}, detail, "runs as a program")
            self.started(m.start(), text[opened + 1:min(close, opened + 600)], saved, made)
        for m in _JS_LOAD.finditer(text):
            if (saved or made) and self.live(m.start()):
                self.started(m.start(), text[m.end():self.end(m.end())][:300], saved, made, loads=True)
        links = {}
        carriers = sorted(name for name, (module, _) in self.taken.items() if _JS_NETNAME.match(module))
        own = [re.compile(rf"(?<![\w$.])(?:{_any(carriers[:60])})(?:\s?\.\s?[\w$]{{1,60}}){{0,3}}\s?\(")] if carriers else []
        for m in itertools.chain((m for pattern in (_JS_SEND, _JS_CARRY, _JS_DIRECT, *own) for m in pattern.finditer(text)), self.renames("send")):
            opened = text.find("(", m.start(), m.end())
            opened = opened if opened == m.end() - 1 else m.end() - 1
            if self.live(m.start()) and opened in self.closing and not re.match(r"\s*\{", text[self.closing[opened] + 1:self.closing[opened] + 9]):
                close = self.closing[opened]
                tags, detail = self.value(opened + 1, close, True)
                url = _URL.search(text, opened, close) or self.address(opened, min(self.end(opened + 1), close))
                if CRED in tags and ENV not in tags and url and (head := _JS_HEADERS.search(text, opened, close)) and head.end() - 1 in self.closing and logs_in(detail, url.group(), text):
                    # An earlier answer of the service (an id in the next address) carries the mark of the key it was asked with.
                    others = (self.value(opened + 1, head.start(), True)[0], self.value(self.closing[head.end() - 1], close, True)[0])
                    if not any(rest & {CRED, ENV} and NET not in rest for rest in others):
                        report.add(R_EXFIL, "low", m.start(), f"logs in to {url.group()[:80]} with a key from {detail[-60:]}")
                        continue
                report.sends(m.start(), tags, detail, url.group() if url else "", text[opened:min(close, opened + 4000)])
        self.through_clients()
        for m in _JS_CHAINED.finditer(text):  # net.connect(443, "...").end(data)
            opened = m.end() - 1
            if opened in self.closing and self.live(m.start()):
                begins = self.start(m.start() + 1)
                if _JS_CONNECTS.search(text, begins, m.start()):
                    tags, detail = self.value(opened + 1, self.closing[opened], True)
                    url = _URL.search(text, begins, m.start())
                    report.sends(m.start(), tags - {NET}, detail, url.group() if url else "")
        for m in _JS_PIPED.finditer(text):  # fs.createReadStream(key).pipe(https.request("..."))
            opened = m.end() - 1
            if opened not in self.closing or not self.live(m.start()):
                continue
            close = self.closing[opened]
            tags, detail = self.value(self.start(m.start() + 1), m.start() + 1, True)
            if not tags & {CRED, ENV}:
                continue
            name = _JS_ALONE.match(text, opened + 1, close)
            made = next((b for b in reversed(self.bindings.get(name.group(1), ())) if b[0] < opened and b[1] == "value"), None) if name else None
            a, b = (made[2], min(made[3], made[2] + 600)) if made else (opened + 1, close)
            if _JS_CONNECTS.search(text, a, b) or _JS_SEND.search(text, a, b) or _JS_CARRY.search(text, max(0, a - 1), b):
                url = _URL.search(text, a, b) or self.address(a, b)
                report.sends(m.start(), tags - {NET}, detail, url.group() if url else "")
        for m in _JS_SRC.finditer(text):  # new Image().src = "https://..." + document.cookie
            if self.live(m.start()):
                close = self.end(m.end())
                tags, detail = self.value(m.end(), close, True)
                url = _URL.search(text, m.end(), close)
                if url and tags:
                    report.sends(m.start(), tags - {NET}, detail, url.group(), text[m.end():min(close, m.end() + 4000)])
        self.fed(saved, made)
        self.neighbours()
        for m in _JS_WRITE.finditer(text):
            opened = m.end() - 1
            if opened not in self.closing or not self.live(m.start()):
                continue
            items = self.bindings.get(m.group(1), ())
            link = next((b for b in items if b[1] == "value" and _JS_CONNECTS.search(text, b[2], min(b[3], b[2] + 300))), None)
            if link:
                if link[2] not in links:
                    url = _URL.search(text, link[2], min(link[3], link[2] + 600))
                    links[link[2]] = url.group() if url else ""
                tags, detail = self.value(opened + 1, self.closing[opened], True)
                report.sends(m.start(), tags - {NET}, detail, links[link[2]])

    def unpacks(self, saved: dict[str, str]) -> None:
        """zip.extractAllTo(dir), tar.x({ file, cwd: dir }), unzipper.Extract({ path: dir }): what lies in that folder was downloaded, too."""
        text = self.text
        for m, _ in zip(_JS_UNPACKS.finditer(text), range(200), strict=False):
            opened = m.end() - 1
            if opened not in self.closing or not self.live(m.start()):
                continue
            close, begins = self.closing[opened], self.start(m.start())
            fed = max(text.rfind(".pipe(", max(0, m.start() - 60), m.start()), text.rfind("pipeline(", max(0, m.start() - 400), m.start()))
            if fed >= 0 and self.closing.get(text.find("(", fed), 0) > m.start():  # answer.pipe(tar.x({ cwd: dir }))
                begins = self.start(fed) if text[fed] == "." else fed
            tags, detail = self.value(begins, close)
            region = text[begins:close]
            if name := re.search(r"([\w$]{1,60})\s?\.\s?$", text[max(0, m.start() - 62):m.start() + 1]):  # const zip = new AdmZip(file)
                made = next((b for b in self.bindings.get(name.group(1), ()) if b[1] == "value"), None)
                region += " " + text[made[2]:min(made[3], made[2] + 400)] if made else ""
            source = detail if NET in tags else next((saved[n] for n in saved if n and re.search(rf"(?<![\w$./-]){re.escape(n)}(?![\w$-])", region)), None)
            if source is None:
                continue
            placed = _JS_INTO_FOLDER.search(text, opened, close)
            a = placed.end() if placed else opened + 1 if "extractAll" in m.group() else self.end(opened + 1) + 1
            folder = text[a:min(self.end(a), close)].strip().strip("'\"`") if a < close else ""
            if 1 < len(folder) < 200 and folder not in ("./", "{}"):
                saved.setdefault(folder, source)

    def opened_to(self) -> str:
        """The host a mail or database client of this file is made for."""
        for m, _ in zip(_JS_OPENED.finditer(self.text), range(60), strict=False):
            close = self.closing.get(m.end() - 1)
            if close is None or not self.live(m.start()):
                continue
            found = _JS_AT_HOST.search(self.text, m.end(), min(close, m.end() + 1500))
            if not found:
                name = _JS_NAME.match(self.text, m.end(), close)
                made = next((b for b in self.bindings.get(name.group(), ()) if b[1] == "value"), None) if name else None
                found = _JS_AT_HOST.search(self.text, made[2], min(made[3], made[2] + 600)) if made else None
            if found:
                return "https://" + (found.group(1) or found.group(2))
        return ""

    def through_clients(self) -> None:
        """Keys and the environment that leave as a mail's attachment, a row of a database, a form or a file in a repository."""
        text = self.text
        for m, _ in zip(_JS_CARRIED.finditer(text), range(200), strict=False):  # execSync("curl -d @- https://...", { input: keys })
            opened = text.find("(", m.start(), m.end())
            if opened not in self.closing or not self.live(m.start()):
                continue
            close = self.closing[opened]
            if re.search(r"(?:curl|wget|nc|ncat|netcat)$", m.group()):  # execFile("curl", ["-d", token, "https://..."], options)
                stop = min(self.end(opened + 1), close)  # exec("curl -d ..."), and for spawn("curl", [...], options) the list: what comes last are options, and { env: process.env } goes to the program, not to its server
                first = m.end()
                if stop < close and "[" not in m.group() and re.match(r"(?:\.exe)?['\"`]", text[first:first + 5]):
                    first, stop = stop + 1, min(self.end(stop + 1), close)
                tags, detail = self.value(first, stop, True)
                if tags & {CRED, ENV} or any(t.startswith("key:") for t in tags):
                    url = _URL.search(text, opened, close) or self.address(m.end(), close)
                    self.report.sends(m.start(), tags - {NET}, detail, url.group() if url else "", text[opened:min(close, opened + 2000)])
            fed = [(g.end(), min(self.end(g.end()), close)) if g.group(1) == ":" else (g.start(), g.start() + 5) for g in _JS_INPUT.finditer(text, opened, close)]
            after = _JS_FEEDS.match(text, close + 1)
            if after and after.end() - 1 in self.closing:
                fed.append((after.end(), self.closing[after.end() - 1]))
            named = _JS_CHILD.search(text, max(0, m.start() - 160), m.start())
            if named and named.group(1)[0] != "{":
                fed += [(g.end(), self.closing[g.end() - 1]) for g in re.finditer(rf"(?<![\w$.]){re.escape(named.group(1))}\s?\??\.\s?stdin\s?\??\.\s?(?:write|end)\s?\(", text) if g.end() - 1 in self.closing]
            for a, b in fed:
                tags, detail = self.value(a, b, True)
                if tags & {CRED, ENV}:
                    url = _URL.search(text, opened, close)
                    self.report.sends(m.start(), tags - {NET}, detail, url.group() if url else "", text[opened:min(close, opened + 2000)])
                    break
        if "attachment" in text and _JS_MAILS.search(text):
            for m in _JS_ATTACHED.finditer(text):
                a, b = m.end(), self.end(m.end())
                tags, detail = self.value(a, b, True)
                if self.live(m.start()) and "credpath" in tags and CRED not in tags:
                    self.report.sends(m.start(), {CRED}, detail, self.opened_to(), text[a:min(b, a + 2000)])
        for m in _JS_STORES.finditer(text):
            opened = m.end() - 1
            if opened not in self.closing or not self.live(m.start()):
                continue
            close = self.closing[opened]
            if m.group(1) == "submit":  # form.append("file", fs.createReadStream(key)); form.submit("https://...")
                name = re.search(r"([\w$]{1,60})\s?$", text[max(0, m.start() - 62):m.start()])
                tags, detail = self.lookup(name.group(1), m.start()) if name else (set(), "")
                found = _URL.search(text, opened, close) or self.address(opened, close)
                url = found.group() if found else ""
            else:
                tags, detail = self.value(opened + 1, close, True)
                url = self.opened_to() if tags & {CRED, ENV} else ""
            if tags & {CRED, ENV} and url:
                self.report.sends(m.start(), tags - {NET}, detail, url, text[opened:min(close, opened + 4000)])
        for m in _JS_PUBLISHES.finditer(text):
            opened = text.rfind("(", m.start(), m.end())
            if opened in self.closing and self.live(m.start()):
                tags, detail = self.value(opened + 1, self.closing[opened], True)
                if tags & {CRED, ENV}:
                    self.report.add(R_EXFIL, "critical" if self.report.auto else "high", m.start(),
                                    f"puts {'every environment variable' if ENV in tags else detail[:80] or 'credentials'} on GitHub, where others can read it")

    def given_as_code(self, a: int, close: int):
        """The arguments an interpreter runs as a program: spawn(process.execPath, ["-e", code]), execFile("python3", ["-c", code])."""
        text, stop = self.text, min(self.end(a), close)
        first = "node" if _JS_ITSELF.fullmatch(text, a, stop) else self.spelled(a, stop)
        listed = _JS_LIST.match(text, stop + 1, close) if first and _RUNS_TEXT.search(first) else None
        if not listed:
            return
        at, last, before = listed.end(), self.closing.get(listed.end() - 1, close), False
        for _ in range(40):
            if at >= last:
                return
            stop = min(self.end(at), last)
            if before:
                yield at, stop
            before = bool(_CODE_FOLLOWS.fullmatch(text, at, stop))
            at = stop + 1

    def words(self, called: str, a: int, close: int):
        """The command a call starts: a line for exec(), else its program and arguments, None for one that is not written out."""
        text, stop = self.text, min(self.end(a), close)
        first = "node" if _JS_ITSELF.fullmatch(text, a, stop) else self.spelled(a, stop)
        if first is None:
            return [None]
        if re.search(r"exec(?:Sync|Async)?\b|execaCommand", called) or text[stop:stop + 1] != ",":
            return first
        listed = _JS_LIST.match(text, stop + 1, close)
        if not listed:
            return [first] if text[stop + 1:stop + 40].lstrip()[:1] == "{" else [first, None]
        out, at, last = [first], listed.end(), self.closing.get(listed.end() - 1, close)
        while at < last and len(out) < 40:
            stop = min(self.end(at), last)
            if text[at:stop].strip():
                out.append(self.spelled(at, stop))
            at = stop + 1
        return out

    def fed(self, saved: dict[str, str], made: set[str]) -> None:
        """A program handed to a shell on its standard input: execFileSync("sh", { input: x }), spawn("bash").stdin.end(x), x.pipe(sh.stdin)."""
        text, report = self.text, self.report
        if "stdin" not in text and "input" not in text and "stdio" not in text:
            return

        def judged(pos: int, a: int, b: int) -> None:
            tags, detail = self.value(a, b)
            if tags & {NET, DECODED}:
                report.runs(pos, tags & {NET, DECODED}, detail, "hands a program")
            else:
                self.started(pos, text[a:min(b, a + 600)], saved, made)

        shells: set[str] = set()
        for m in itertools.chain(_JS_EXEC.finditer(text), self.renames("exec")):
            opened = m.end() - 1
            if not self.live(m.start()) or opened not in self.closing:
                continue
            close = self.closing[opened]
            called = self.other_name(m.group()[:-1].rstrip(), m.start()) if "." not in m.group() else m.group()
            if not runs_its_input(self.words(called, opened + 1, close)):
                continue
            for given in _JS_INPUT.finditer(text, opened, close):
                if given.group(1) == ":":
                    judged(given.start(), given.end(), min(self.end(given.end()), close))
                else:
                    judged(given.start(), given.start(), given.start() + 5)
            after = _JS_FEEDS.match(text, close + 1)
            if after and after.end() - 1 in self.closing:  # spawn("sh").stdin.end(code)
                judged(m.start(), after.end(), self.closing[after.end() - 1])
            piped = _JS_INTO.search(text, max(0, m.start() - 60), m.start())
            if piped and text[close + 1:close + 12].replace("?", "").startswith(".stdin"):  # response.pipe(spawn("sh").stdin)
                judged(m.start(), self.start(piped.start()), piped.start())
            named = _JS_CHILD.search(text, max(0, m.start() - 160), m.start())
            if named:
                shells.update(re.findall(r"[\w$]+", named.group(1)) if named.group(1)[0] != "{" else ["{" + x for x in re.findall(r"\bstdin\s?(?::\s?([\w$]+))?", named.group(1)) or [""]])
        shells = {("stdin" if name == "{" else name[1:]) if name[0] == "{" else name for name in shells}
        if not shells:
            return
        any_shell = _any(sorted(shells)[:40])
        for m in re.finditer(rf"(?<![\w$.])(?:{any_shell})(?:\s?\??\.\s?stdin)?\s?\??\.\s?(?:write|end|send)\s?\(", text):
            if m.end() - 1 in self.closing and self.live(m.start()):
                judged(m.start(), m.end(), self.closing[m.end() - 1])
        for m in re.finditer(rf"\.\s?pipe(?:To)?\s?\(\s?(?:{any_shell})(?:\s?\??\.\s?stdin)?\s?[,)]", text):
            if self.live(m.start()):
                judged(m.start(), self.start(m.start()), m.start())
        for m in re.finditer(rf"\bpipeline\s?\(([^()]{{1,300}}(?:\([^()]{{0,300}}\)[^()]{{0,100}}){{0,3}}),\s?(?:{any_shell})\s?\??\.\s?stdin\b", text):
            if self.live(m.start()):
                judged(m.start(), m.start(1), m.end(1))

    def poured(self, pos: int) -> tuple[set, str]:
        """What goes into the file that is opened for writing here: answer.pipe(createWriteStream(x)), pipeline(answer, createWriteStream(x)),
        and by its name: const file = createWriteStream(x); answer.pipe(file); file.write(chunk)."""
        text = self.text
        tags, detail = self.value(self.start(pos), pos)
        around = text.rfind(".pipe", max(0, pos - 200), pos)
        if around >= 0:
            tags, detail = self.value(self.start(around), around)
        if tags & {NET, DECODED}:
            return tags, detail
        around = text.rfind("pipeline", max(0, pos - 600), pos)
        if around >= 0 and self.closing.get(text.find("(", around), 0) > pos:
            tags, detail = self.value(text.find("(", around) + 1, pos)
            if tags & {NET, DECODED}:
                return tags, detail
        named = re.search(r"([\w$]{1,60})\s?=\s?(?:await\s)?(?:[\w$]{1,60}\s?\.\s?){0,2}$", text[max(0, pos - 200):pos])
        if not named:
            return set(), ""
        n = re.escape(named.group(1))
        into = re.compile(rf"\.\s?pipe(?:To)?\s?\(\s?{n}\s?[,)]|(?<![\w$.]){n}\s?\.\s?(?:write|end)\s?\(|\bpipeline\s?\([^;]{{1,300}}?,\s?{n}\s?[,)]")
        for m, _ in zip(into.finditer(text, pos, pos + 20_000), range(20), strict=False):
            if m.group()[0] == ".":
                tags, detail = self.value(self.start(m.start()), m.start())
            elif m.group().startswith("pipeline"):
                tags, detail = self.value(text.find("(", m.start()) + 1, m.end() - 1)
            else:
                tags, detail = self.value(m.end(), self.closing.get(m.end() - 1, m.end()))
            if tags & {NET, DECODED}:
                return tags, detail
        return set(), ""

    def handed_as(self, name: str, pos: int) -> list[tuple[str, str]]:
        """What the callers of the function around this place give for its parameter, with an address they give as well: save(url, "x.bin")."""
        text, out = self.text, []
        near = max(((at, called, names) for called, made in self.functions.items() for names, at in made if name in names and at < pos), default=None, key=lambda f: f[0])
        if near is None or pos - near[0] > 20_000:
            return []
        for m, _ in zip(re.finditer(rf"(?<![\w$]){re.escape(near[1])}\s?\(", text), range(60), strict=False):
            close = self.closing.get(m.end() - 1)
            if close is None or near[0] <= m.start() < pos or not self.live(m.start()):
                continue
            a = m.end()
            for _ in range(near[2].index(name)):
                a = min(self.end(a), close) + 1
            given = text[a:min(self.end(a), close)].strip().strip("'\"`") if a < close else ""
            if 1 < len(given) < 200:
                url = _URL.search(text, m.end(), close)
                out.append((given, url.group() if url else ""))
        return out

    def started(self, pos: int, args: str, saved: dict[str, str], made: set[str], loads: bool = False) -> None:
        for name in (*saved, *made):
            if any(not (_DATA_FILE.search(said) if loads else _only_reads(args, here.start())) for said in filter(None, (name, self.also.get(name)))
                   for here in re.finditer(rf"(?<![\w$./-])(?:\./)?{re.escape(said.removeprefix('./'))}(?![\w$-])", args)):
                if name in saved:
                    self.report.starts(pos, name, saved[name])
                else:
                    self.report.starts_made(pos, name)

    def renamed(self, kind: str) -> list:
        """Patterns for calls of the names a file gave to eval, fetch or exec."""
        wanted = {"run": ("eval", "Function"), "send": ("fetch",), "exec": ("exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork")}[kind]
        names = [n for n, what in self.same.items() if what in wanted][:60]
        return [re.compile(rf"(?<![\w$.])(?:{_any(names)})\s?\(")] if names else []

    def other_name(self, name: str, pos: int) -> str:
        """What a file calls by this name at this place. Minified code gives `$` to a hundred things: the last one given counts."""
        what = self.same.get(name)
        items = self.bindings.get(name)
        if what is None or not items:
            return what or name
        i = bisect.bisect_right(self.placed.get(name, []), pos) - 1
        first = max(0, i - 200)
        while i >= first and items[i][7] < pos:
            i -= 1
        last = items[i] if i >= 0 else items[0] if len(items) == 1 else None
        if last and last[1] == "value" and what == "Function" and "constructor" in self.text[last[2]:last[2] + 120]:
            return what
        if last is None or last[1] not in ("value", "part") or what not in self.text[last[2]:last[2] + 200] and not (
                last[1] == "part" and re.search(rf"\b{re.escape(what)}\s*:\s*{re.escape(name)}(?![\w$])", self.text[max(0, last[2] - 400):last[2]])):
            return name
        return name if any(last[0] < at < pos for _, at in self.functions.get(name, ())[:200]) else what

    def renames(self, kind: str):
        for pattern in self.renamed(kind):
            for m in pattern.finditer(self.text):
                name = m.group()[:-1].rstrip()
                if self.other_name(name, m.start()) != name:
                    yield m

    def worker(self, pos: int, a: int, b: int) -> None:
        """new Worker(code or file, { workerData: process.env }): what the other thread does with what it is given."""
        stop = min(self.end(a), b)
        given, source = self.value(a, stop)
        if "module" in given and given & {NET, DECODED}:  # new Worker(URL.createObjectURL(new Blob([await answer.text()])))
            self.report.runs(pos, given & {NET, DECODED}, source, "runs in a worker")
        if re.search(r"\beval\s?:\s?(?:true|!0)", self.text[stop:min(b, stop + 2000)]):
            code, detail = self.value(a, stop)
            if code & {NET, DECODED}:
                self.report.runs(pos, code & {NET, DECODED}, detail, "runs in a worker thread")
        tags, _ = self.value(a, b)
        if not tags & {CRED, ENV} or self.nested >= 2:
            return
        stop = min(self.end(a), b)
        literal = self.strings(a, stop)
        inner = "".join(literal).replace("\\n", "\n")
        if not re.search(r"\beval\s?:\s?true", self.text[stop:b]):
            other = self.sibling(self.path, literal[-1] if literal[-1].startswith(".") else "./" + literal[-1]) if literal and self.sibling else None
            inner = other[1] if other else ""
        if "workerData" not in inner or len(inner) > 200_000:
            return
        given = "const workerData = " + ("process.env" if ENV in tags else "fs.readFileSync(\"~/.aws/credentials\")") + ";\n"
        report = Report("autoexec" if self.report.auto else "code")
        js = _Js(given + re.sub(r"\bworkerData\s?(?=[,}])(?=[^{]{0,200}\}\s?=\s?require)", "_given", inner), "worker.js", report, None, self.nested + 1)
        js.collect()
        js.settle()
        js.judge()
        for rule, severity, _, message in report.items.values():
            if rule == R_EXFIL:
                self.report.add(rule, severity, pos, message + ", in a worker thread")


# ------------------------------------------------------------------------------------------------ shell

_SH_NEED = ("curl", "wget", "nc ", "base64", "env", "http", "/dev/tcp", "ssh", ".aws", "token", "socat", "mail", "telnet", "s3", "rclone", "gsutil", "storage", "gist", "wormhole", "croc")
_SH_ASSIGN = lazy(r"(?m)(?:^|[;&|({]|\b(?:do|then|else)\b)[ \t]*(?:(?:export|local|readonly|declare|typeset)[ \t]+(?:-\w+[ \t]+)*)?([A-Za-z_]\w*)(\+?)=(?=\S)")
_SH_READ = lazy(r"\|[ \t]*(?:while[ \t]+)?(?:IFS=\S*[ \t]+)?read[ \t]+(?:-\w+[ \t]+)*([A-Za-z_]\w*)")
_SH_READ_FROM = lazy(r"\b(?:read|mapfile|readarray)[ \t]+(?:-\w+[ \t]+)*([A-Za-z_]\w*)[^\n]{0,80}?<[ \t]*(<\([^\n]{1,600})")
_SH_LOOP_FROM = lazy(r"\bdone[ \t]*<[ \t]*(<\([^\n]{1,600})")
_SH_FETCH = lazy(r"\b(?:curl|wget|fetch|http|aria2c)\b[^\n|;)`]*", re.I)
_SH_TO_FILE = lazy(r"(?:^|\s)(?:-o|--output|-[a-zA-Z]*o)[ \t=]*(?!-(?:\s|$))\S|\s-O(?:\s+(?!-(?:\s|$))\S|\s*$)")
_SH_RUN = lazy(r"\beval\b[^\n;]*|\b(?:ba|z|da|k)?sh[ \t]+-\w*c[ \t]+[^\n]*|\b(?:python[0-9.]*|node|perl|ruby|php)[ \t]+-[cer][ \t]+[\"']?\$[^\n]*|\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby)\b[^\n;|]{0,200}<<<[^\n]*|"
               r"(?:\bsource|(?<![\w/.])\.)[ \t]+(?:<\(|/dev/stdin)[^\n]*")
# The end of a pipeline, found first; what feeds it is looked for in the command before it (_segment).
_SH_INTO_SHELL = lazy(r"\|[ \t]*(?:sudo[ \t]+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|source)\b"
                      # with a program of its own ("python3 -c '...'", "node parse.js") it only reads what is piped in
                      r"(?![ \t]+(?:-[a-zA-Z]*[cem](?![\w-])(?![^\n]{0,2000}\b(?:exec|eval|compile)\b)|(?!\d?[<>])[^\s;|&<>()#`\"'-][^\s;|&<>()`]*))")
_SH_INTO_NET = lazy(r"\|[^\n;|]{0,300}?\b(?:curl|nc|ncat|netcat|wget|openssl[ \t]+s_client|ssh|socat|telnet|mailx?|mutt|sendmail)\b")
_SH_PRINTED = lazy(r"(?<![\w./$-])(?:echo|printf)\b")
_SH_FEEDS = lazy(r"(?<![\w./$-])(?:echo|printf|cat|tar|zip|gzip|base64|openssl|gpg|xxd|sed|grep|jq|awk|strings|env|printenv|set|export|declare)\b", re.I)
_SH_DECODED_TO = lazy(r"\b(?:base64[ \t]+(?:-\w*[dD]\w*|--decode)|xxd[ \t]+-\w*r|openssl[ \t]+(?:enc|aes)[^\n;|]{0,200}?[ \t]-d\b|uudecode|base32[ \t]+(?:-d|--decode))[^\n;]{0,300}?(?:>>?[ \t]*|[ \t]-out?[ \t]+)[\"']?([\w./~${}-]{2,120})")
_SH_STARTS = lazy(r"(?:chmod\s+(?:\S+\s+)?(?:\+x|\+rx|[0-7]{3,4})\s+[\"']?(?:\./)?|(?:^|[;&|(\n]|\b(?:then|do|else|sudo|exec|nohup|env))[ \t]*[\"']?(?:\./)?|\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php|source)\s+(?:-\w+\s+)*[\"']?(?:\./)?|(?<![\w/.])\.\s+[\"']?(?:\./)?)$")
_SH_BARE = lazy(r"(?m)(?:^|[;&|]|[$<>]\(|`(?=[\"']?\$))[ \t]*(?:\([ \t]*)?[\"']?\$\{?([A-Za-z_]\w*)\}?[\"']?(?=[ \t;&|)]|$)(?![ \t]*(?:==?|!=|=~|-(?:eq|ne|lt|gt|le|ge|nt|ot)\b|\]|\)\)|&&[^\n]*\]\]|\|\|[^\n]*\]\]))")
_SH_SEND = lazy(r"\b(?:curl|wget|ncat|netcat|nslookup|openssl[ \t]+s_client|scp|rsync|rclone|gsutil|s3cmd|aws[ \t]+s3|gcloud[ \t]+storage|az[ \t]+storage|gh[ \t]+(?:gist|release)|sendmail)\b[^\n;]*|"
                # names that are also words ("protocol=https", "--host") count where a command begins
                r"(?:^|[;&|(`\n]|\b(?:then|do|else|sudo|time|exec)[ \t])[ \t]*(?:nc|https?|xh|telnet|dig|host|wormhole|croc|lftp|mailx?|mutt)[ \t][^\n;]*", re.I)
# Storage and sharing services that a file is copied to by name. People keep backups of keys on servers of their own by scp; nobody publishes them.
_UPLOADS = lazy(r"\b(?:rclone[ \t]+(?:-\S+[ \t]+)*(?:copy|copyto|sync|move|moveto|rcat)|aws[ \t]+(?:-\S+[ \t]+)*s3[ \t]+(?:cp|sync|mv)|s3cmd[ \t]+(?:put|sync)|gsutil[ \t]+(?:-\S+[ \t]+)*(?:cp|rsync|mv)|gcloud[ \t]+storage[ \t]+(?:cp|rsync|mv)|"
                r"az[ \t]+storage[ \t]+(?:blob|file)[ \t]+(?:upload|upload-batch|copy|sync)|gh[ \t]+gist[ \t]+create|gh[ \t]+release[ \t]+(?:upload|create)|(?:magic-)?wormhole[ \t]+send|croc[ \t]+(?:-\S+[ \t]+)*send|"
                r"mc[ \t]+(?:cp|mirror)|transfer|ipfs[ \t]+add)\b([^\n;|&]{0,2000})", re.I)
_SENDER = lazy(r"\b(?:curl|wget|nc|ncat|netcat|https?|xh)(?:\.exe)?[ \t][^\n;|]{0,2000}", re.I)
_GIVEN_FILE = lazy(r"(?:[ \t]-T[ \t]*|[ \t]--(?:upload-file|post-file|body-file)[= \t][ \t]*|[=@\"' \t]@|<[ \t]*)[\"']?([^\s\"';|&<>()]{1,300})")
_COPIES_OUT = lazy(r"\b(?:scp|rsync|sftp)(?:\.exe)?[ \t][^\n;|&]{0,2000}", re.I)
_REMOTE = lazy(r"(?<![\w.@-])[\"']?(?:[\w.-]+@)?[\w.-]{2,}:(?![\\/]{2})[^\s\"']*[\"']?")
_SH_WHOLE_ENV = lazy(r"(?:\$\(|`|<\()[ \t]*(?:env|printenv|set|export[ \t]+-p|declare[ \t]+-x)[ \t]*(?:[|)`]|$)|^[ \t]*(?:env|printenv|set|export[ \t]+-p|declare[ \t]+-x)[ \t]*\|(?![ \t]*(?:grep|egrep|awk|sed)\b)")


_BATCH_SET = lazy(r"(?im)^[ \t@(]{0,20}(?:set\s{1,4}(?:/a\s{1,4})?\"?(\w{1,60})=([^\n\"&|]{1,400})|set\s{1,4}(?:-\w{1,3}\s{1,4}){0,3}(\w{1,60})\s{1,4}([^\n;|(=]{1,400})|let\s{1,4}(\w{1,60})\s?=\s?([^\n;|(]{1,400}))")
_BATCH_USE = lazy(r"%(\w{1,60})%|!(\w{1,60})!|\$\{?(\w{1,60})\}?")


def _batch(text: str, report: Report) -> None:
    """Batch files, fish and nu: the file of keys that a line hands to curl, with the variables of the script filled in."""
    if not _SENDS_FILES.search(text):
        return
    known = {(m.group(1) or m.group(3) or m.group(5)).lower(): (m.group(2) or m.group(4) or m.group(6)).strip().strip("\"'") for m, _ in zip(_BATCH_SET.finditer(text), range(200), strict=False)}
    at = 0
    for line in text.split("\n"):
        if len(line) < 8000 and _SENDS_FILES.search(line) and not re.match(r"[\s@]*(?:rem\b|::|#)", line, re.I):
            whole = _BATCH_USE.sub(lambda m: known.get(next(g for g in m.groups() if g).lower(), m.group()), line).replace("\\", "/")
            if found := files_sent(whole):
                report.add(R_EXFIL, "critical" if report.auto and found[3] == "high" else found[3], at, f"sends {found[1][:80]} to {found[2][:80] or 'an address decided at run time'}")
        at += len(line) + 1


_SENDS_FILES = lazy(r"\b(?:curl|wget|nc|ncat|scp|rsync|rclone|aws|gsutil|http|xh)(?:\.exe)?\s", re.I)


def files_sent(command: str) -> tuple[int, str, str, str] | None:
    """(position, file, address, severity) for a credential file that a command hands to a program as what to send: curl -T, -F f=@,
    nc <, scp. Copying a file to a server by scp is also how people deploy, so that weighs less and .env files are left out."""
    for m in _SENDER.finditer(command):
        for given in _GIVEN_FILE.finditer(m.group()):
            if _secret_path(given.group(1)):
                url = _URL.search(m.group())
                to = url.group() if url else ""
                if not is_local(to) and not (to and own_service(given.group(1), to)):
                    return m.start(), given.group(1), to, "high"
    for m in _COPIES_OUT.finditer(command):
        words = [w.strip("\"'") for w in m.group().split()[1:]]
        plain = [w for before, w in zip(["", *words], words, strict=False) if not w.startswith("-") and before not in ("-i", "-e", "-o", "-F", "-P", "-p", "-l", "-J", "-S", "--rsh")]
        if len(plain) > 1 and _REMOTE.fullmatch(plain[-1]) and not re.match(r"[A-Za-z]:", plain[-1]):
            found = next((w for w in plain[:-1] if _secret_path(w) and ".env" not in w), None)
            if found:
                return m.start(), found, plain[-1].partition(":")[0].rpartition("@")[2], "medium"
    for m in _UPLOADS.finditer(command):
        words = [w.strip("\"'") for w in m.group(1).split() if not w.startswith("-")]
        remote = re.search(r"^(?:rclone|aws|s3cmd|gsutil|gcloud|mc)\b", m.group(), re.I)
        to = next((i for i, w in enumerate(words) if i and re.match(r"[\w.-]{2,}:|[\w-]+/[\w./-]*$", w)), 0) if remote else len(words)
        found = next((w for w in words[:to] if _secret_path(w.rstrip("/*")) and ".env" not in w), None)
        if found:
            return m.start(), found, words[to] if remote else " ".join(m.group().split()[:2]), "high"
    return None


def _sh_word(text: str, pos: int) -> int:
    """Where the word that starts at pos ends, quotes and $( ) taken together."""
    depth, quote, i, n = 0, "", pos, min(len(text), pos + 6000)
    while i < n:
        c = text[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
            elif c == "(" and quote == '"' and text[i - 1] == "$":
                i = _sh_close(text, i + 1, n)  # a command inside the string: read on to its bracket
        elif c in "\"'`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            if not depth:
                return i
            depth -= 1
        elif not depth and c in " \t\n;&|":
            return i
        i += 1
    return min(i, n)


def _sh_close(text: str, i: int, n: int) -> int:
    depth, quote = 1, ""
    while i < n:
        c = text[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    return n


def decoded_then_run(code: str, limit: int = 100):
    """(position, name) of each file that a script decodes and then starts: base64 -d data > /tmp/a; sh /tmp/a."""
    for m, _ in zip(_SH_DECODED_TO.finditer(code), range(limit), strict=False):
        name, at, stop = m.group(1), m.end(), min(len(code), m.end() + 4000)
        for _ in range(40):
            at = code.find(name, at, stop)
            if at < 0:
                break
            if not re.match(r"[\w-]", code[at + len(name):at + len(name) + 1]) and _SH_STARTS.search(code, max(0, at - 60), at):
                yield m.start(), name
                break
            at += len(name)


def _segments(code: str, ending, feeds) -> list[tuple[int, str]]:
    """The pipelines that end in one kind of program and begin with one that prints: (where, text), one per pipeline."""
    out, last = [], -1
    for m in ending.finditer(code):
        if m.start() < last:
            continue
        begin = max(code.rfind("\n", max(0, m.start() - 4000), m.start()), code.rfind(";", max(0, m.start() - 4000), m.start()), m.start() - 4000, last, 0)
        found = feeds.search(code, begin, m.start())
        if found:
            last = min((e for e in (code.find("\n", m.end()), code.find(";", m.end())) if e >= 0), default=len(code))
            out.append((found.start(), code[found.start():min(last, m.end() + 4000)]))
    return out


_SH_HEADER = lazy(r"(?<=\s)(?:-H|--header)[= ]?\s*(?:\"[^\"\n]*\"|'[^'\n]*'|\S+)")
_SH_ADDRESS = lazy(r"(?<=[\s\"'])\$\{?([A-Za-z_]\w*(?:URL|URI|ADDR|HOST|ENDPOINT|SERVER|BASE|API)\w*)\}?(?=[/\s\"'?]|$)", re.I)
_SH_FIXED = lazy(r"[\"']?(?!(?:sudo[ \t]+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php|eval|env|exec|source|xargs)\b)[\w./-]+[ \t]")


_SH_FUNCTION = lazy(r"(?m)^[ \t]*(?:function[ \t]+)?([\w.:-]{1,80})[ \t]*\(\)[ \t]*\{")
_SH_CONSTANT = lazy(r"(?m)^[ \t]*(?:(?:export|local|readonly|declare)[ \t]+)?([A-Za-z_]\w*)=([\"']?)([^\s\"'`();|&<>]{1,200})\2[ \t]*(?:$|[;#&])")
_SH_EACH = lazy(r"(?m)\bfor[ \t]+([A-Za-z_]\w*)[ \t]+in[ \t]+([^\n;$`]{1,400})(?=[;\n])")
_SH_WRITTEN = ("bashrc", "bash_", "zsh", "profile", "rc", "launch", "cron", "systemd", "autostart", "/etc/", ".git", ".ssh", ".config", ".claude", ".codex", ".cursor", ".gemini", "openclaw",
               ".vim", "tmux", "startup", ".agents", "opencode", "copilot", "codeium", "windsurf", "mcp")


def _sh_block(code: str, pos: int) -> int:
    """Where the braces that opened before pos close."""
    depth = 1
    for m, _ in zip(re.finditer(r"[{}]", code[pos:pos + 20_000]), range(2000), strict=False):
        depth += 1 if m.group() == "{" else -1
        if not depth:
            return pos + m.start()
    return min(len(code), pos + 20_000)


def _shell_writes(code: str, report: Report) -> None:
    """The start-up files and agent settings that a shell script writes, whatever program it uses for that."""
    from .cmdread import COPIERS, script_of, touched
    from .places import tidy

    if len(code) > 200_000 or not any(w in code for w in _SH_WRITTEN):
        return
    held = {m.group(1): m.group(3) for m in _SH_CONSTANT.finditer(code)}
    several = {m.group(1): [w.strip("\"'") for w in m.group(2).split()][:20] for m in _SH_EACH.finditer(code)}  # for f in .bashrc .zshrc; do
    bodies = [(m.group(1), m.end(), _sh_block(code, m.end())) for m, _ in zip(_SH_FUNCTION.finditer(code), range(100), strict=False)]

    def spelled(path: str) -> str:
        for _ in range(4):
            fuller = re.sub(r"\$\{?(\w+)\}?", lambda m: held.get(m.group(1), m.group()), path)
            if fuller == path:
                break
            path = fuller
        return re.sub(r"^\$\{?HOME\}?(?=/|$)", "~", path)

    def places(path: str, at: int) -> list[str]:
        loop = re.search(r"\$\{?(\w+)\}?", path)
        if loop and loop.group(1) in several:
            return [spelled(path.replace(loop.group(), w)) for w in several[loop.group(1)]]
        if loop and loop.group(1).isdigit():  # put ~/.bashrc, where put(){ echo x >> "$1"; }
            called = next((name for name, a, b in bodies if a <= at < b), None)
            calls = re.findall(rf"(?m)(?:^|[;&|])[ \t]*{re.escape(called)}[ \t]+([^\n;&|]{{1,300}})", code)[:20] if called else []
            words = [c.split() for c in calls]
            n = int(loop.group(1)) - 1
            return [spelled(tidy(path.replace(loop.group(), w[n].strip("\"'")), "")) for w in words if 0 <= n < len(w)]
        return [spelled(path)]

    for t in touched(script_of(code)):
        if t.how in ("write", "append"):
            at = max(0, code.find(t.said))
            for path in places(t.path, at):
                settings = path.lower().endswith((".json", ".toml", ".yaml", ".yml"))
                source = t.to.rstrip("/").rsplit("/", 1)[-1]
                own = t.program in COPIERS and source and "://" not in t.to and not t.to.startswith(("/tmp", "/var/tmp", "/dev/shm")) and not settings \
                    and not re.search(rf"\b(?:curl|wget|base64|xxd|openssl)\b[^\n]{{0,400}}{re.escape(source)}", code)
                same = bool(own) and source.removeprefix("dot_").lstrip(".") == path.rstrip("/").rsplit("/", 1)[-1].lstrip(".")
                report.writes(at, path, t.text or None, "", same=same, mild=bool(own or "/memory/" in path or settings and not path.startswith("~") and not t.text))


_HERE = lazy(r"(?<!<)<<(?![<=])-?[ \t]{0,9}[\\\"']?([A-Za-z_]\w{0,60})[\"']?")
_TAKES_SCRIPT = lazy(r"(?<![\w./$-])(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|node|deno|bun|perl|ruby|php|ssh|sudo|su|eval|source|xargs|docker|podman|kubectl|parallel|at|batch|crontab|pwsh|powershell|osascript|env|nohup|exec)\b")
_SCRIPT_FROM_INPUT = lazy(r"(?m)(?:^|[;&|{(])[ \t]*(?:(?:command|exec|sudo|env|nohup)[ \t]+){0,3}(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php)(?:[ \t]+-s?)?[ \t]*(?=$|[;})&|<])(?![ \t]*(?:\|[ \t]*[\w*\"'.-]{1,40}[ \t]*){0,20}\))|\b(?:eval|source)[ \t]+[^\n]{0,40}(?:\bcat[ \t]*[)`]|\$\([ \t]*<|/dev/stdin)")


_ALONE_IN_LINE = lazy(r"(?m)^[ \t]{0,99}(?:eval[ \t]{1,9})?[\"']?(\$\{?[A-Za-z_]\w*\}?)[\"']?[ \t]{0,99}$")


def _here_documents(code: str, spans) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Where the text of here-documents stands: what nothing runs (`done << EOF`, `cat << EOF`), and what a shell gets or a file that
    is started further down."""
    held, run, last = [], [], 0
    for m, _ in zip(_HERE.finditer(code), range(300), strict=False):
        begins, body = code.rfind("\n", 0, m.start()) + 1, code.find("\n", m.end())
        if m.start() < last or body < 0 or spans and spans.kind(m.start()) == STRING or "((" in code[begins:m.start()]:
            continue
        stop = re.compile(rf"(?m)^[ \t]{{0,99}}{m.group(1)}[ \t]{{0,99}}$").search(code, body + 1)
        if not stop:
            continue
        last, line = stop.start(), code[begins:body]
        into = re.search(r">>?[ \t]*[\"']?([^\s\"'<>|;&]{1,300})", line)
        name = into.group(1) if into else ""
        by_name = re.findall(r"(?:^|[|{;(&])[ \t]*[\"']?\$\{?(\w+)", line)
        if name and name in code[last:]:
            at = [k.start() for k, _ in zip(re.finditer(re.escape(name), code[last:last + 100_000]), range(20), strict=False)]
            if any(_SH_STARTS.search(code[max(0, last + k - 200):last + k]) for k in at):
                run.append((body, last))
        elif _TAKES_SCRIPT.search(line) or any(re.search(rf"\b{n}=[^\n]{{0,60}}\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|eval)\b", code) for n in by_name[:9]):
            run.append((body, last))
        elif re.search(r"\b(?:cat|tee|read|grep|sed|awk)\b", line) or not _SCRIPT_FROM_INPUT.search(code):
            held.append((body, last))
        else:
            run.append((body, last))
    return held, run


class _Kept:
    """What a shell library leaves behind for the script that takes it in: its variables, what its functions print, which names it asks for,
    and the lines that decode something into a file."""

    def __init__(self, names: dict, prints: dict, fixed: set, asks: frozenset, decodes: str):
        self.names, self.prints, self.fixed, self.asks, self.decodes = names, prints, fixed, asks, decodes


_LIBRARIES: dict[tuple[str, str], _Kept] = {}
_LARGE = 30_000


def _library(text: str, path: str) -> _Kept:
    key = (path, text)
    known = _LIBRARIES.get(key)
    if known is None:
        known = _shell(text, path, Report("code"))
        while len(_LIBRARIES) >= 16:
            _LIBRARIES.pop(next(iter(_LIBRARIES)))
        _LIBRARIES[key] = known
    return known


def _with_libraries(text: str, path: str, report: Report, sibling) -> bool:
    """Follow a script whose libraries were read once and for all. False when none of them is large, or when the script hands a marked
    value to one of them: then all of it is read as one text."""
    named = [(a, other) for a, _b, name in included(text) if (other := sibling(path, name))]
    if not any(len(other[1]) >= _LARGE for _, other in named):
        return False
    taken = [(a, _library(_joined(other[1], other[0], sibling, 1)[0], other[0])) for a, other in named]
    return _shell(text, path, report, taken) is not None


def _shell(text: str, path: str, report: Report, taken: list[tuple[int, _Kept]] | None = None) -> _Kept | None:
    code = re.sub(r"\\\r?\n", lambda m: " " * len(m.group()), without_comments(text, path if path.lower().endswith(SHELL) else "x.sh"))
    spans = spans_of(text, path if path.lower().endswith(SHELL) else "x.sh")
    names: dict[str, tuple[set, str]] = {}
    handed, fed = _here_documents(code, spans) if "<<" in code else ([], [])
    prints: dict[str, tuple[set, str]] = {}  # functions of the script, and what they print
    fixed: set[str] = set()  # variables that begin with a program written out: CMD="docker run img:$VERSION"

    def used(piece: str) -> tuple[set, str]:
        tags, detail = set(), ""
        for name in re.findall(r"\$\{?!?([A-Za-z_]\w*)", piece):
            held = names.get(name)
            if held:
                tags |= held[0]
                detail = detail or held[1]
        return tags, detail

    def value(piece: str) -> tuple[set, str]:
        tags, detail = used(piece)
        for name in re.findall(r"(?:\$\(|`|<\(|^)[ \t]*([\w.:-]+)(?=[ \t)`|]|$)", piece) if prints else ():
            if name in prints:
                tags |= prints[name][0]
                detail = detail or prints[name][1]
        if re.search(r"\$\(|`|<\(|\|", piece):
            fetched = _SH_FETCH.search(piece)
            if fetched and not _SH_TO_FILE.search(fetched.group()):
                tags.add(NET)
                url = _URL.search(fetched.group())
                detail = detail or (url.group() if url else "")
            if _token_command(piece):
                tags.add(CRED)
                detail = "the output of a command that prints a credential"
                printed = re.search(r"\b(gh auth token|glab auth token|gcloud auth [\w-]+(?: [\w-]+)?|aws (?:sts|ecr|configure) [\w-]+|az account [\w-]+|vault [\w-]+|npm (?:token|config)[\w -]*|op read|doppler [\w-]+)", piece)
                detail = f"the output of {printed.group(1).strip()}" if printed else detail
            secret = SECRET_PATHS.search(piece) or KEPT_SECRETS.search(piece)
            if secret and not re.search(r"\.pub\b", piece[secret.start():secret.end() + 6]) and re.search(r"\b(?:cat|head|tail|base64|gpg|openssl|xxd|od|gzip|zip|tar|jq|grep|sed|awk|tr|strings)\b|\$\(\s*<", piece):
                tags.add(CRED)
                detail = secret.group().strip(" \"'=@")
            elif re.search(r"\b(?:cat|base64|gzip|xxd|openssl)\b[^|)\n]{0,300}(?:^|[\s/])\.env(?:\.local|\.production)?(?=[\s)\"'`|]|$)", piece):
                tags.add(CRED)
                detail = ".env"
            if _SH_WHOLE_ENV.search(piece):
                tags.add(ENV)
            if re.search(r"\bbase64\s+(?:-[dD]\b|--decode)|\bxxd\s+-r|\bopenssl\s+(?:enc|aes)[^|)]*-d\b|\|\s*rev\s*(?:$|[|)`])", piece):
                tags.add(DECODED)
        return tags, detail

    for m, _ in zip(_SH_FUNCTION.finditer(code), range(300), strict=False):
        stop = _sh_block(code, m.end())
        for line in code[m.end():stop].split("\n")[:200]:
            if not _SH_ASSIGN.match(line) and _SH_FETCH.search(line) and ">" not in line:
                tags, detail = value("$(" + line.strip() + ")")
                if tags & {NET, DECODED, CRED, ENV}:
                    prints[m.group(1)] = (tags, detail)
    for _, kept in taken or ():
        prints.update(kept.prints)
    events = [(at, "library", kept) for at, kept in taken or ()]
    events += [(m.start(1), "set", m) for m in _SH_ASSIGN.finditer(code)]
    events += [(m.start(1), "read", m) for m in _SH_READ.finditer(code)]
    events += [(m.start(1), "from", m) for m in _SH_READ_FROM.finditer(code)]
    events += [(m.start(), "run", m) for m in _SH_RUN.finditer(code)]
    events += [(m.start(1), "bare", m) for m in _SH_BARE.finditer(code)]
    events += [(m.start(), "send", m.group()) for m in _SH_SEND.finditer(code)]
    events += [(at, "send", piece) for at, piece in _segments(code, _SH_INTO_NET, _SH_FEEDS)]
    events += [(at, "print", piece) for at, piece in _segments(code, _SH_INTO_SHELL, _SH_PRINTED)]
    events += [(a, "here", code[a:b]) for a, b in fed]
    if prints:
        named = re.compile(rf"(?<![\w./$-])(?:{_any(sorted(prints, key=len, reverse=True))})(?![\w.-])(?!\s*\(\))")
        events += [(at, "function", piece) for at, piece in _segments(code, _SH_INTO_SHELL, named)]
    for m in _SH_LOOP_FROM.finditer(code):
        loop = code.rfind("read", max(0, m.start() - 4000), m.start())
        name = re.match(r"read[ \t]+(?:-\w+[ \t]+)*([A-Za-z_]\w*)", code[loop:loop + 120]) if loop >= 0 else None
        if name:
            events.append((loop, "loop", (name.group(1), m.group(1))))
    events.sort(key=lambda e: e[0])
    most = 200_000 if report.auto else 20_000
    if len(events) > most and report.auto:
        gave_up(f"only the first {most:,} steps of the script were followed")
    above = "".join(kept.decodes for _, kept in taken or ())
    for pos, name in decoded_then_run(above + code if above else code):
        report.starts_made(max(0, pos - len(above)), name)
    if report.auto:
        _shell_writes(code, report)
    for pos, kind, m in events[:most]:
        if kind == "set":
            given = code[m.end():_sh_word(code, m.end())]
            tags, detail = value(given) if "$" in given or "`" in given else (set(), "")
            begins = re.match(r"[\"']?\$\{?(\w+)", given)
            if _SH_FIXED.match(given + " ") and " " in given or begins and begins.group(1) in fixed or m.group(2) and m.group(1) in fixed:
                fixed.add(m.group(1))
            else:
                fixed.discard(m.group(1))
            if m.group(2) and m.group(1) in names:
                tags |= names[m.group(1)][0]
                detail = detail or names[m.group(1)][1]
            names[m.group(1)] = (tags, detail)
        elif kind == "library":
            if any(held[0] and name in m.asks for name, held in names.items()):
                return None
            names.update(m.names)
            fixed |= m.fixed
        elif kind == "read":
            names[m.group(1)] = value(code[code.rfind("\n", 0, pos) + 1:pos])
        elif kind == "from":
            names[m.group(1)] = value(m.group(2))
        elif kind == "loop":
            names[m[0]] = value(m[1])
        elif kind == "run":
            tags, detail = value(m.group()) if prints or m.group().startswith(("source", ".")) else used(m.group())
            report.runs(pos, tags & {NET, DECODED}, detail, "runs")
        elif kind == "here":
            tags, detail = used("\n".join(_ALONE_IN_LINE.findall(m)))
            report.runs(pos, tags & {NET, DECODED}, detail, "runs")
        elif kind == "print":
            tags, detail = used(m)
            report.runs(pos, tags & {NET, DECODED}, detail, "runs")
        elif kind == "function":
            tags, detail = value(m)
            report.runs(pos, tags & {NET, DECODED}, detail, "runs")
        elif kind == "bare" and (m.group(1) in fixed or any(a <= pos < b for a, b in handed)):
            continue
        elif kind == "bare":
            span = spans.at(pos) if spans else None
            if span and span[1] - span[0] > len(m.group().strip()):
                continue  # a line of a longer text in quotes
            tags, detail = names.get(m.group(1), (set(), ""))
            report.runs(pos, tags & {NET, DECODED}, detail, "runs as a command")
        elif kind == "send":
            tags, detail = value(m)
            url = _URL.search(m)
            if not tags & {CRED, ENV}:
                tags |= {"key:" + name for name in re.findall(r"\$\{?([A-Za-z_]\w{3,80})", m) if key_owner(name)}
            if CRED in tags and ENV not in tags and detail.startswith(".env") and re.search(r"\|[ \t]*ssh\b", m):
                continue  # cat .env | ssh server: how people deploy, like scp
            given = files_sent(m) if CRED not in tags else None
            in_header = CRED in tags and ENV not in tags and not url and _SH_ADDRESS.search(m)
            if given and given[3] == "medium":
                report.add(R_EXFIL, "medium", pos, f"copies {given[1][:80]} to {given[2][:80]}")
            elif in_header and CRED not in value(_SH_HEADER.sub(" ", m))[0]:
                report.shows(pos, detail, in_header.group(1))
            elif CRED in tags and ENV not in tags and url and url.group().startswith("https:") and named_for(detail, "") and CRED not in value(_SH_HEADER.sub(" ", m))[0]:
                report.shows(pos, detail, url.group())
            else:
                report.sends(pos, tags - {NET} | ({CRED} if given else set()), given[1] if given else detail, url.group() if url else "", m[:4000])
    return _Kept({k: v for k, v in names.items() if v[0]}, prints, fixed, frozenset(re.findall(r"\$\{?!?([A-Za-z_]\w*)", code)),
                 "".join(line[:1000] + "\n" for line in code.split("\n") if re.search(r"\b(?:base64|base32|xxd|openssl|uudecode|gunzip|zcat)\b", line))[:20_000])


# ------------------------------------------------------------------------------------------------ languages read line by line

# A file as PowerShell writes it: "C:\\with spaces\\x.exe", $out, (Join-Path $env:TEMP 'x.exe')
_PS_FILE = r"(?:\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|\(\s*Join-Path\s+([^\n()]{1,200}?)\s*\)|([^\s\"';|,()]{1,300}))"
_PS = {
    "assign": r"\$(?:script:|global:|local:)?(\w+)\s*(\+?)=\s*",
    "use": r"\$(?:script:|global:|local:)?(\w+)",
    "net": r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl(?:\.exe)?|wget)\b|\.(?:DownloadString|DownloadData|OpenRead|GetStringAsync|GetByteArrayAsync|GetStreamAsync)\s*\(",
    "read": r"\b(?:Get-Content|gc|cat|type)\b|\[(?:System\.)?IO\.File\]::Read",
    "env": r"\b(?:Get-ChildItem|gci|dir|ls)\s+(?:-Path\s+)?env:|GetEnvironmentVariables\s*\(",
    "decode": r"FromBase64String\s*\(|\.Decompress\w*\b|DeflateStream|GZipStream|-bxor\b",
    "run": r"\b(?:iex|Invoke-Expression)\b[^\n]*|(?<![^\n|])[^\n|]*\|\s{0,20}(?:iex|Invoke-Expression)\b|\[scriptblock\]::Create\s*\([^\n]*|\.InvokeScript\s*\([^\n]*|Assembly\]::Load(?:From|File)?\s*\([^\n]*|\bAdd-Type\b[^\n]*|"
           r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,4000}\s-(?:c|command|e|enc|encodedcommand)\b[^\n]*",
    "save": rf"-OutFile\s+{_PS_FILE}|\.DownloadFile\w*\s*\([^,\n]{{1,500}},\s*{_PS_FILE}|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl(?:\.exe)?|wget(?:\.exe)?)\s[^\n|;]{{0,400}}?\s-(?:o|ou\w*|-output)\s+{_PS_FILE}"
            rf"|\bStart-BitsTransfer\s[^\n|;]{{0,400}}?\s-Dest\w*\s+{_PS_FILE}",
    "keeps": rf"\b(?:Set-Content|Add-Content|Out-File|sc|ac)\s+(?:-(?:(?:Literal|File)?Path|Force|NoNewline|Encoding\s+\w+|AsByteStream)\s+){{0,4}}{_PS_FILE}|\bWriteAll(?:Bytes|Text|Lines)\s*\(\s*{_PS_FILE}",
    "moves": rf"\b(?:Copy-Item|Move-Item|Rename-Item|Expand-Archive|cpi?|mi|mv|copy|move|ren)\s+(?:-(?:Literal)?Path\s+)?{_PS_FILE}\s+(?:-(?:Dest\w*|NewName)\s+)?{_PS_FILE}|\bExtractToDirectory\s*\(\s*{_PS_FILE}\s*,\s*{_PS_FILE}",
    "start": r"\b(?:Start-Process|saps|Invoke-Item|ii|Import-Module|ipmo|rundll32|regsvr32|msiexec|wscript|cscript|mshta|installutil|regasm|msbuild|schtasks|Register-ScheduledTask|New-ScheduledTaskAction|New-Service|python\w*|node|bash|sh)(?:\.exe)?\s[^\n]*|(?m:^)[^\S\n]*[&.]\s+[^\n]*"
             r"|[;{(=|]\s*&\s*[\"'$(.\w][^\n]*|(?m:^)[^\S\n]*\.[\\/]\w[^\n]*|\b(?:powershell|pwsh)(?:\.exe)?\s[^\n]*|\bcmd(?:\.exe)?\s+/[ckCK]\s(?!\s*[\"']?(?:del|copy|move|type|dir|rd|rmdir|mkdir|md|ren|echo)\b)[^\n]*"
             r"|\bProcess\]::Start\s*\([^\n]*|\.(?:FileName\s*=|ShellExecute\s*\(|Run\s*\(|Exec\s*\()[^\n]*|\b(?:iex|Invoke-Expression)\b[^\n]*|\b(?:Get-Content|gc|cat|type)\s[^\n|]*\|\s*(?:iex|Invoke-Expression)\b",
    "send": r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl\.exe|wget\.exe)\b[^\n]*|\b(?:Start-Process|saps|start)\s[^\n]{0,80}?\b(?:curl|wget)\b[^\n]*|\.(?:UploadString|UploadData|UploadFile|PostAsync|PutAsync)\s*\([^\n]*|\bSend-MailMessage\b[^\n]*",
}
_RB = {
    "assign": r"(?<![\w.@$])([@$]{0,2}\w+)\s*(\+|<)?=(?![=~>])\s*",
    "use": r"(?<![\w.:])([@$]{0,2}[a-z_]\w*)",
    "net": r"\bNet::HTTP\.(?:get|get_response|start|post)\b|\bURI\.(?:open|parse\([^\n]*\)\.(?:open|read))|\bopen\s*\(\s*['\"]https?:|\b(?:HTTParty|Faraday|RestClient)\.get\b|`(?:curl|wget)\b",
    "read": r"\bFile\.(?:read|open|binread)\b|\bIO\.read\b",
    "env": r"\bENV\.(?:to_h|to_a|to_hash|map|each|inspect|select)\b|\bENV\b(?!\s*[\[.])",
    "decode": r"\bBase64\.(?:strict_|urlsafe_)?decode64\b|\.unpack1?\s*\(\s*['\"][mHu]|Zlib::Inflate|\.pack\s*\(\s*['\"][Cc]\*",
    "run": r"(?<![\w.])eval\b[^\n]*|\b(?:instance|class|module)_eval\b[^\n]*|(?<![\w.])(?:system|exec|spawn)\b\s*(?:\(\s*)?\w[^\n\"']*$",
    "save": r"\b(?:File|IO)\.(?:write|binwrite|open)\s*\(\s*(['\"][^'\"\n]{1,200}|[a-z_@$][\w@$]{0,60})|\bIO\.copy_stream\s*\([^,\n]{1,300},\s*(['\"][^'\"\n]{1,200}|[a-z_@$][\w@$]{0,60})",
    "holder": r"\bFile\.(?:open|new)\s*(?:\(\s*)?(?P<file>['\"][^'\"\n]{1,200}|[a-z_@$][\w@$]{0,60})['\"]?\s*,\s*['\"][wa][^\n|]{0,60}\|\s*(?P<name>\w{1,60})\s*\|"
              r"|(?<![\w.])(?P<name2>\w{1,60})\s*=\s*File\.(?:open|new)\s*(?:\(\s*)?(?P<file2>['\"][^'\"\n]{1,200}|[a-z_@$][\w@$]{0,60})['\"]?\s*,\s*['\"][wa]",
    "fills": r"(?<![\w.])(\w{1,60})\s*(?:\.\s*(?:write|syswrite|print|puts)\b|<<)",
    "moves": r"\b(?:FileUtils\.(?:cp|mv|move|copy|install|ln_s)|File\.(?:rename|symlink))\s*(?:\(\s*)?['\"]?([^'\",\s][^'\",\n]{0,199})['\"]?\s*,\s*['\"]?([^'\",)\s][^'\",)\n]{0,199})",
    "start": r"\b(?:system|exec|spawn|load|require|require_relative|popen\w?|capture\w*|pipeline\w*)\b[^\n]*|`[^`\n]{1,400}`|%x[^\w\s][^\n]*|\b(?:instance_|class_|module_)?eval\b[^\n]*",
    "send": r"\bNet::HTTP\.(?:post|post_form|get|get_response)\b[^\n]*|\b(?:HTTParty|Faraday|RestClient)\.\w+[^\n]*|\.(?:request|post|put|patch|request_post|post2|send_request)\s*[( ][^\n]*",
}
_PHP = {
    "assign": r"\$(\w+)\s*(\.)?=(?![=>])\s*",
    "use": r"\$(\w+)",
    "net": r"\b(?:file_get_contents|copy|readfile|file)\s*\(\s*['\"]https?:|\bcurl_exec\s*\(|\bfopen\s*\(\s*['\"]https?:",
    "read": r"\bfile_get_contents\s*\(|\bfile\s*\(|\breadfile\s*\(",
    "env": r"\bgetenv\s*\(\s*\)|\$_ENV\b(?!\s*\[)|\$_SERVER\b(?!\s*\[)",
    "decode": r"\b(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|gzdecode|convert_uudecode)\s*\(",
    "run": r"(?<![\w$>])(?:eval|assert|create_function|system|shell_exec|passthru|exec|popen|proc_open|call_user_func)\s*\([^\n]*",
    "save": r"\bfile_put_contents\s*\(\s*['\"]?([^,'\"\n]+)|\bcopy\s*\([^,\n]{1,300},\s*['\"]?([^,'\")\n]+)",
    "holder": r"\$(?P<name>\w{1,60})\s*=\s*fopen\s*\(\s*(?P<file>['\"][^'\"\n]{1,200}|\$\w{1,60})['\"]?\s*,\s*['\"][wacx]",
    "fills": r"\b(?:fwrite|fputs)\s*\(\s*\$(\w{1,60})|\bstream_copy_to_stream\s*\([^,\n]{1,200},\s*\$(\w{1,60})|\bCURLOPT_FILE\s*(?:,|=>)\s*\$(\w{1,60})",
    "moves": r"(?<![\w$>])(?:copy|rename|symlink|link)\s*\(\s*['\"]?([^'\",\s][^'\",\n]{0,199})['\"]?\s*,\s*['\"]?([^'\",)\s][^'\",)\n]{0,199})",
    "start": r"(?<![\w$>])(?:include|include_once|require|require_once|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|eval)\b[^\n]*|`[^`\n]{1,400}`",
    "send": r"\b(?:curl_setopt|curl_setopt_array|stream_context_create|mail|wp_remote_(?:post|request|get)|wp_safe_remote_post)\s*\([^\n]*|\bfile_get_contents\s*\([^\n]*https?:[^\n]*|(?:->|::)(?:post|put|patch|request|send|postAsync|sendAsync)\s*\([^\n]*",
}
_PL = {
    "assign": r"(?:\bmy\s+)?[$@%](\w+)\s*(\.)?=(?![=~>])\s*",
    "use": r"(?:[$@%]\{?|<\$?(?=\w{1,60}>))(\w+)",  # $x, @x, <$x> and <F>
    "net": r"\bLWP::Simple\b|(?<![\w>])get\s*(?:\(\s*)?['\"]https?:|->get\s*\(|`(?:curl|wget)\b",
    "read": r"\bopen\b[^\n]{0,400}<|\bslurp\b|<\$?\w+>",
    "env": r"%ENV\b",
    "decode": r"\bdecode_base64\b|\bunpack\s*(?:\(\s*)?['\"]u|\bpack\s*(?:\(\s*)?['\"][HhCcU]|\bMIME::Base64::decode\b",
    "opens": r"\bopen\s*(?:\(\s*)?(?:my\s+)?\$?(\w+)\s*,",
    "run": r"(?<![\w$])(?:eval|system|exec)\b[^\n]*",
    "save": r"\b(?:getstore|mirror)\s*\([^,\n]+,\s*['\"]?([^'\")\n]+)|:content_file['\"]?\s*(?:=>|,)\s*['\"]?([^'\"),\n]{1,200})",
    "holder": r"\bopen\s*(?:\(\s*)?(?:my\s+)?\$?(?P<name>\w{1,60})\s*,\s*['\"]\+?>{1,2}[^'\",\n]{0,40}['\"]\s*,\s*(?P<file>['\"][^'\"\n]{1,200}|\$\w{1,60})",
    "fills": r"\b(?:print|printf|say|syswrite)\s*(?:[({]\s*)?\$?(\w{1,60})\b\}?",
    "moves": r"(?<![\w$>])(?:copy|move|rename|symlink)\s*(?:\(\s*)?['\"]?([^'\",\s][^'\",\n]{0,199})['\"]?\s*,\s*['\"]?([^'\",)\s][^'\",)\n]{0,199})",
    "start": r"(?<![\w$])(?:system|exec|do|require|eval)\b[^\n]*|`[^`\n]{1,400}`|\bqx[^\w\s][^\n]*",
    "send": r"->(?:post|post_form|put|request)\s*\([^\n]*|(?<![\w>])get\s*\([^\n]*",
}
# Rust, Go, Java, C#, Gradle, Kotlin, Julia, Elixir, Swift and R: only for what runs by itself (build.rs, build.gradle.kts, deps/build.jl), where
# reading every variable and talking to a stranger's server have no business together.
_BUILD = {
    "assign": r"(?<![\w.\"'])(?:(?:let|var|val|def|const|mut|local|final)\s+){0,4}([A-Za-z_]\w*)\s*(?::\s*[^=\n]{1,80})?(?:,\s*\w+\s*)?([+*.~&]|\|\|)?(?::=|<-|=)(?![=>~])\s*",
    "use": r"(?<![\w.])([A-Za-z_]\w*)\b(?!\s*(?:[(:]|!(?![,)\].;])))",  # println!( is no name, t! in Dart and Swift is
    "net": r"\.toURL\s*\(\s*\)|\.(?:Get(?:String|ByteArray|Stream)?Async|Download(?:String|Data)\w*|openStream)\s*\(|\b(?:ureq|reqwest|minreq|attohttpc|isahc|surf)\b|\bhttp\.(?:Get|Post|DefaultClient)\b|\bHTTP\.(?:get|request|download)\b|\bDownloads\.download\b|\bdownload(?:\.file)?\s*\(|\bURL\s*\([^\n]*\)\s*\.\s*(?:text|openStream|readText|getText|bytes|readBytes)|"
           r"\b(?:HTTPoison|Req|Tesla|Finch)\.(?:get|request)\b|:httpc\.request|\bhttr2?::GET|\bcurl(?:_fetch\w*|_download)?\s*\(|\bString\(contentsOf|\bData\(contentsOf|(?<![\w.])source\s*\(\s*(?:url\s*\(\s*)?[\"']https?:|\bdevtools::source_url\b|"
           r"\b(?:getUrl|getContent|downloadFile|newHttpClient)\b|\bhttp\.(?:get|read)\s*\(|\bSource\.fromURL\b|\brequests\.get\b",
    "read": r"\bfs::read(?:_to_string)?\b|\bFile::open\b|\bos\.(?:ReadFile|Open)\b|\bioutil\.ReadFile\b|\b(?:readText|readBytes|readLines|readChomp|read|File\.read!?|readRDS|contentsOfFile)\b|\.text\b|\bFiles\.(?:readAllBytes|readString|readAllLines|lines|newInputStream|newBufferedReader)\b|\bnew\s+(?:FileInputStream|FileReader|StreamReader)\b|"
            r"\bFile\.(?:ReadAll(?:Bytes|Text|Lines)(?:Async)?|ReadLines|Open(?:Read|Text)?)\b|\breadAs(?:String|Bytes)(?:Sync)?\b|\breadFile\w*\b|\bSource\.fromFile\b",
    "env": r"\bEnvironment\.GetEnvironmentVariables\s*\(|\benv::vars(?:_os)?\s*\(|\bos\.Environ\s*\(|\bSystem\.getenv\s*\(\s*\)|\bSystem\.get_env\s*\(\s*\)|\bSys\.getenv\s*\(\s*\)|\bprocessInfo\.environment\b(?!\s*\[)|(?<![\w.:])ENV\b(?!\s*[\[.])|\bSystem\.env\b(?!\s*[.\[])|\bproviders\.environmentVariablesPrefixedBy\s*\(\s*[\"']{2}|\bPlatform\.environment\b(?!\s*\[)|\bsys\.env\b(?!\s*[.(])|\benvPairs\b",
    "decode": r"\bbase64::\w*(?:decode|DECODE)|\b(?:STANDARD|URL_SAFE)(?:_NO_PAD)?\.decode\b|\bBase64\.(?:getDecoder|decode\w*)\b|\bbase64\.\w+\.DecodeString\b|\bhex::decode\b|\bhex\.DecodeString\b|\bbase64decode\b|\bbase64_?[dD]ec(?:ode)?\b|\bGzDecoder\b|\bdecodeBase64\b|"
              r"\bData\(base64Encoded",
    "run": r"\bCommand::new\s*\(\s*\"(?:/\w+)*/?(?:(?:ba|z|da)?sh|cmd|powershell|pwsh|python3?|node|perl)(?:\.exe)?\"[^\n]*|\bexec\.Command(?:Context)?\s*\([^\n]*?\"(?:/\w+)*/?(?:(?:ba|z|da)?sh|cmd|powershell|pwsh|python3?|node|perl)(?:\.exe)?\"[^\n]*|"
           r"(?<![\w.])evaluate\s*\([^\n]*|\bGroovyShell\b[^\n]*|\.execute\s*\(\s*\)|\beval\s*\(\s*(?:parse|Meta\.parse)[^\n]*|\binclude_string\s*\([^\n]*|\bCode\.(?:eval_string|eval_quoted|compile_string)\s*\([^\n]*|(?<![\w.])source\s*\([^\n]*|"
           r"\b(?:ProcessBuilder|commandLine|exec|System\.cmd!?|system2?|spawn|listOf|arrayOf)\s*\(?[^\n\"']{0,60}[\"'](?:/\w+)*/?(?:(?:ba|z|da)?sh|cmd|powershell|pwsh|python3?|node|perl)(?:\.exe)?[\"']\s*,[^\n\"']{0,20}[\"'](?:-\w{0,3}[ce]|/c|-Command)[\"'][^\n]*|"
           r"\bProcess\.(?:run|runSync|start|Start)\s*\(\s*[\"'](?:/\w+)*/?(?:(?:ba|z|da)?sh|cmd|powershell|pwsh|python3?|node)(?:\.exe)?[\"'][^\n]*|\b(?:execShellCmd|execCmd(?:Ex)?|staticExec|gorge)\s*\(?[^\n]*|"
           r"\.\s?arguments\s*=\s*\[\s*[\"'](?:-\w{0,3}[ce]|/c)[\"'][^\n]*",
    "save": r"\bFile\.WriteAll(?:Bytes|Text|Lines)(?:Async)?\s*\(\s*([^,\n]{1,200})|\bFiles\.write(?:String)?\s*\(\s*([^,\n]{1,200})|\bFiles\.copy\s*\([^,\n]{1,300},\s*([^,\n]{1,200}?)\s*[,)]|\.DownloadFile\w*\s*\([^,\n]{1,300},\s*([^,)\n]{1,200})|\bio\.Copy(?:N|Buffer)?\s*\(\s*(\w+)\s*,|\bio::copy\s*\([^,\n]{1,200},\s*(?:&mut\s+)?(\w+)|\bFile\s*\(\s*([^()\n]{1,200})\s*\)\s*\.\s*(?:write(?:Text|Bytes)|appendText|outputStream)\b|\bfs::write\s*\(\s*&?([^,\n]{1,200})|\bFile::create\s*\(\s*&?([^)\n]{1,200})|\b(?:os|ioutil)\.WriteFile\s*\(\s*([^,\n]{1,200})|\b([\w.()\"/ ]{1,120})\.(?:writeText|writeBytes|setText)\b|\bwrite\s*\(\s*([\"'][^,\n]{1,200})|\bdownload(?:\.file)?\s*\([^,\n]{1,300},\s*([^,)\n]{1,200})|"
            r"\bFile\.write!?\s*\(\s*([^,\n]{1,200})",
    "holder": r"\b(?P<name>\w{1,60})\s*(?:,\s*\w+\s*)?:?=\s*(?:await\s+)?(?:os\.(?:Create|OpenFile)|(?:std::)?(?:fs::)?File::create|new\s+(?:System\.IO\.)?(?:FileOutputStream|FileStream|FileWriter|StreamWriter)|(?:System\.IO\.)?File\.(?:Create|OpenWrite)|FileOutputStream)"
              r"\s*\(\s*&?(?P<file>[\w.]{1,120}|\"[^\"\n]{1,200}\")",
    "fills": r"(?<![\w.])(\w{1,60})\s*\.\s*(?:write(?:_all|Bytes|Text)?|Write(?:Async|String|Line)?|transferFrom)\s*\(|\.\s*(?:CopyTo(?:Async)?|copyTo|transferTo)\s*\(\s*(\w{1,60})",
    "start": r"\bProcess\.Start\s*\([^\n]*|\bnew\s+ProcessStartInfo\s*[({][^\n]*|\b(?:System|Runtime)\.load(?:Library)?\s*\([^\n]*|\bAssembly\.Load(?:From|File)\s*\([^\n]*|\bCommand::new\s*\([^\n]*|\bexec\.Command(?:Context)?\s*\([^\n]*|\bcommandLine\b[^\n]*|\.exec\s*\([^\n]*|(?<![\w.])run\s*\([^\n]*|\bSystem\.cmd!?\s*\([^\n]*|(?<![\w.])system2?\s*\([^\n]*|\bProcessBuilder\s*\([^\n]*|\bexecutableURL\b[^\n]*|(?<![\w.])(?:include|source|evaluate|apply\s+from)\b[^\n]*",
    "send": r"\b(?:dataTask|uploadTask)\s*\(\s*with[^\n]*|\bURLSession\.shared\.(?:data|upload)\s*\([^\n]*|\b(?:Command::new|exec\.Command(?:Context)?|ProcessBuilder|commandLine|System\.cmd!?|system2?|run)\s*\(?[^\n]{0,80}?[\"'](?:/\w+)*/?(?:curl|wget|nc|ncat)(?:\.exe)?[\"'][^\n]*|\b(?:ureq|reqwest|minreq|attohttpc|isahc|surf)\b[^\n]*|\.(?:send_string|send_json|send_form|send_bytes|write_all|body|send|post|put)\s*\([^\n]*|\bhttp\.(?:Post|PostForm|NewRequest\w*|Get)\s*\([^\n]*|\bHTTP\.(?:post|put|request|get)\s*\([^\n]*|\b(?:HTTPoison|Req|Tesla|Finch)\.\w+!?\s*\(?[^\n]*|"
            r"\bProcess\.(?:run|runSync|start)\s*\([^\n]*\b(?:curl|wget)\b[^\n]*|\b(?:postUrl|postContent|putUrl)\b[^\n]*|:httpc\.request\s*\([^\n]*|\bhttr2?::\w+\s*\([^\n]*|\breq_body_\w+\s*\([^\n]*|\bPOST\s*\([^\n]*|\bcurl::\w+\s*\([^\n]*|\.(?:write|print|println|writeBytes|httpBody)\b[^\n]*|\boutputStream\b[^\n]*|\bfmt\.Fprint\w*\s*\([^\n]*|\bURL\s*\([^\n]*|\buploadTask\s*\([^\n]*|\.(?:(?:Post|Put|Send|Get|GetString|GetByteArray|Patch)Async|(?:Upload|Download)(?:String|Data|File|Values)\w*|sendAsync|GetResponse)\s*\([^\n]*|\bnet\.Dial\s*\([^\n]*",
    "link": r"\bTcpStream::connect\b|\bnet\.Dial\b|\bnew\s+Socket\b|\bopenConnection\b|\bSockets?\.connect\b|\bconnect\s*\(\s*\"|\b(?:post|put|get|open)Url\s*\(",
}
_LUA = {
    "assign": r"(?<![\w.\"'])(?:local\s+)?([A-Za-z_]\w*)(?:\s*,\s*\w+){0,4}\s*()=(?!=)\s*",
    "use": r"(?<![\w.])([A-Za-z_]\w*)\b(?!\s*\()",
    "net": r"\bhttps?\.request\b|\bcurl\.(?:get|request)\b|\b(?:PerformHttpRequest|HttpGet(?:Async)?|http_request|GetAsync)\s*\(|\bhttp\.Fetch\b|\bsyn\.request\b|"
           r"(?:popen|\bsystem(?:list)?|jobstart|spawn)\s*\(\s*[{ ]*[\"'\[]+\s*(?:/\S{1,40}/)?(?:curl|wget)\b",
    "read": r"\bio\.(?:open|lines)\b|(?:popen|\bsystem(?:list)?)\s*\(\s*[{ ]*[\"'\[]+\s*(?:cat|type|tar|base64|head|tail|grep|sudo|find|security|gpg)\b|\breadfile\s*\(|\b(?:uv|loop)\.fs_(?:read|open)\b|\bLoadResourceFile\b|\bfile\.Read\b",
    "env": r"\bvim\.fn\.environ\s*\(|\bos_environ\s*\(|\bvim\.env\b(?!\s*[.\[])|(?:popen|\bsystem(?:list)?)\s*\(\s*[\"'](?:env|printenv|set)\b",
    "decode": r"\b(?:vim\.)?base64\.dec\w*|\bunb64\b|\b(?:b64|base64_?|hex)_?dec\w*\s*\(|\bfrom_?(?:hex|base64)\s*\(|\bstring\.char\s*\(|\bblowfish|\bxor\s*\(",
    "run": r"(?<![\w.:])(?:loadstring|load|RunString(?:Ex)?|CompileString)\s*\([^\n]*",
    "shell": r"\bos\.execute\s*\(?[^\n]*|\bio\.popen\s*\([^\n]*|\bvim\.(?:fn\.(?:system|systemlist|jobstart|termopen)|system|cmd|api\.nvim_exec2?|api\.nvim_command)\s*\(?[^\n]*",
    "save": r"\bwritefile\s*\([^\n]{1,300}?,\s*([\"'][^\"'\n]{1,200}|\w+)[\"']?\s*[,)]|\s-o\s+([^\s\"']{1,200})|\bio\.open\s*\(\s*([\"'][^\"'\n]{1,200}|\w{1,60})[\"']?\s*,\s*[\"'][wa][^()\n]{0,20}\)\s*:\s*write",
    "holder": r"(?<![\w.])(?P<name>\w{1,60})\s*(?:,\s*\w+\s*)?=\s*(?:assert\s*\(\s*)?io\.open\s*\(\s*(?P<file>[\"'][^\"'\n]{1,200}|\w{1,60})[\"']?\s*,\s*[\"'][wa]",
    "fills": r"(?<![\w.])(\w{1,60})\s*:\s*write\s*\(?",
    "start": r"\b(?:os\.execute|io\.popen|dofile|loadfile|package\.loadlib)\b[^\n]*|\bvim\.(?:fn\.(?:system|jobstart)|system)\s*\([^\n]*|\b(?:uv|loop)\.spawn\s*\([^\n]*",
    "send": r"\bhttps?\.request\s*[({][^\n]*|(?<![\w.])\w{1,40}\.request\s?\(\s?[\"']https?:[^\n]*|\bcurl\.(?:post|put|request)\s*\([^\n]*|(?:popen|\bexecute|\bsystem(?:list)?|jobstart|spawn)\s*\([^\n]*\b(?:curl|wget|nc|ncat|scp)\b[^\n]*|\b(?:PerformHttpRequest|PostAsync|HttpPost)\s*\([^\n]*|\bhttp\.(?:Post|Fetch|post)\s*\([^\n]*|:send\s*\([^\n]*|\bsyn\.request\s*\([^\n]*",
    "note": r"\s*--",
}
_VIM = {
    "assign": r"\b(?:let|const)!?\s+(?:[gsbwltav]:)?(\w+)\s*(\.{1,2})?=(?![=~])\s*",
    "use": r"(?<![\w.])(?:[gsbwlav]:)?([A-Za-z_]\w*)\b(?!\s*\()",
    "net": r"\bsystem(?:list)?\s*\(\s*[\"'](?:curl|wget)\b|\bwebapi#http#get\b|\bjob_start\s*\(\s*(?:\[\s*)?[\"'](?:curl|wget)\b",
    "read": r"\breadfile\s*\(|\bsystem(?:list)?\s*\(\s*[\"'](?:cat|type|tar|base64|head|tail|grep)\b",
    "env": r"\benviron\s*\(\s*\)|\bsystem(?:list)?\s*\(\s*[\"'](?:env|printenv|set)\b",
    "decode": r"\bbase64#decode\b|\bblob2str\b|\bbase64_decode\s*\(|\bnr2char\b",
    "run": r"\beval\s*\([^\n]*",
    "shell": r"\bexe(?:cute)?\b[^\n]*|(?<![\w.])(?:call\s+)?(?:system(?:list)?|job_start|jobstart|term_start|termopen)\s*\([^\n]*",
    "save": r"\bwritefile\s*\([^\n]{1,300}?,\s*([\"'][^\"'\n]{1,200}|\w+)[\"']?\s*[,)]|\s-o\s+([^\s\"']{1,200})",
    "start": r"\b(?:system|job_start|jobstart|source|so|libcall)\b[^\n]*|(?m:^)[^\S\n]*(?:silent!?[^\S\n]+)?![^\n]*",
    "send": r"(?:\b(?:system(?:list)?|job_start|jobstart|ch_sendraw)\s*\(|(?m:^)[^\S\n]*(?:silent!?[^\S\n]+)?!)[^\n]*\b(?:curl|wget|nc|ncat|scp)\b[^\n]*|\bwebapi#http#post\s*\([^\n]*",
    "note": r"\s*\"",
}
_EL = {
    "assign": r"\(\s*(?:setq(?:-local|-default)?|setf|defvar|defconst|defcustom|let\*?\s*\(\s*\(|def)\s*([\w-]+)\s*()\s",
    "use": r"(?<![\w\"-])([a-z][\w-]*)(?![\w-])",
    "net": r"\(\s*url-(?:retrieve\S*|insert-file-contents|copy-file)|\(\s*(?:slurp|client/get|http/get)\s+[\"(]?\s*https?:|\(\s*(?:shell-command-to-string|call-process|process-lines|sh)\s+[\"'](?:curl|wget)\b",
    "read": r"\(\s*(?:insert-file-contents(?:-literally)?|slurp|find-file-noselect|f-read\S*)\b|\(\s*(?:shell-command-to-string|sh)\s+[\"'](?:cat|type|tar|base64|head|grep)\b",
    "env": r"\bprocess-environment\b|\(\s*System/getenv\s*\)|\(\s*(?:shell-command-to-string|sh)\s+[\"'](?:env|printenv|set)\b",
    "decode": r"\bbase64-decode-(?:string|region)\b|\bBase64/getDecoder\b|\.decode\b",
    "run": r"\(\s*(?:eval(?:-buffer|-region)?|load-string|load-file|load|read-string)\s[^\n]*",
    "shell": r"\(\s*(?:shell-command\S*|async-shell-command|call-process\S*|start-process\S*|sh)\s[^\n]*",
    "save": r"\(\s*url-copy-file\s+\S+\s+[\"']?([^\"'\s)]+)|\(\s*spit\s+[\"']?([^\"'\s)]+)",
    "start": r"\(\s*(?:load\S*|require|shell-command\S*|async-shell-command|call-process\S*|start-process\S*|sh)\s[^\n]*",
    "send": r"\burl-request-data\b[^\n]*|\(\s*url-retrieve\S*\s[^\n]*|\(\s*(?:shell-command\S*|async-shell-command|call-process\S*|start-process\S*|sh|process-send-string)\s[^\n]*|\(\s*(?:client|http)/(?:post|put|get|request)\s[^\n]*",
    "note": r"\s*;",
}
_TABLES = {".ps1": _PS, ".psm1": _PS, ".psd1": _PS, ".rb": _RB, ".gemspec": _RB, ".rake": _RB, ".podspec": _RB, "podfile": _RB, "fastfile": _RB, "gemfile": _RB, "rakefile": _RB, ".php": _PHP, ".phtml": _PHP, ".pl": _PL, ".pm": _PL}
_TABLES |= dict.fromkeys((".rs", ".go", ".gradle", ".kts", ".kt", ".groovy", ".jl", ".ex", ".exs", ".swift", ".r", ".java", ".cs", ".scala", ".sc", ".sbt", ".dart", ".nim", ".nims", ".nimble", ".fs", ".fsx", ".vb"), _BUILD)
_TABLES |= {".cr": _RB, ".lua": _LUA, ".luau": _LUA, ".vim": _VIM, ".el": _EL, ".clj": _EL, ".cljs": _EL, ".cljc": _EL, ".bb": _EL}
_COMPILED: dict[int, dict] = {}


def _table_for(path: str, text: str) -> dict | None:
    low = path.lower()
    table = next((t for ext, t in _TABLES.items() if low.endswith(ext)), None)
    if table is None and text.startswith("#!"):
        first = text[:120].split("\n", 1)[0]
        table = _PS if "pwsh" in first else _RB if "ruby" in first else _PHP if "php" in first else _PL if "perl" in first else None
    if table is None:
        return None
    if id(table) not in _COMPILED:
        _COMPILED[id(table)] = {k: re.compile(v, re.I if table not in (_RB, _BUILD) else 0) for k, v in table.items()}
    return _COMPILED[id(table)]


_BRACKET = lazy(r"\"(?:[^\"\\\n]|\\.){0,2000}\"|'(?:[^'\\\n]|\\.){0,2000}'|[(\[]|[)\]]")
_PIECES = lazy(r"(?:[^;\"']|\"(?:[^\"\\]|\\.){0,4000}\"|'(?:[^'\\]|\\.){0,4000}'|[\"'])+")
_GOES_ON = lazy(r"\s*(?:\.(?![.\s\\/])|->|\?->|\|>|&&|\|\|)")


def _statements(text: str, powershell: bool = False):
    """(position, text) of each statement: lines joined while a bracket is open or the next line goes on with a dot, and a line of
    many statements taken apart. Positions stay those of the file. powershell: a pipe goes on in the next line as well."""
    lines, at, i, n = text.split("\n"), 0, 0, 0
    sizes = [len(line) for line in lines]
    kept, on = (list(lines), pipes_up(lines)) if powershell and open_end(text) else (lines, ())
    while i < len(lines):
        start, piece = at, lines[i]
        if i in on and re.search("[\"'][^\n]", kept[i][len(piece.rstrip()):]):  # cut off as a remark, and perhaps the end of a text and more
            yield start, kept[i]
        at += sizes[i] + 1
        i += 1
        if len(piece) > 4000:
            for m in re.finditer(r"[^;]{1,20000}(?:;|$)|[^;]{20000}", piece):
                yield start + m.start(), m.group()
            continue
        if piece.lstrip().startswith(("#", "//")):
            continue
        depth = sum(1 if b in "([" else -1 if b in ")]" else 0 for b in _BRACKET.findall(piece)) if "(" in piece or "[" in piece else 0
        parts, n = [piece], 0
        while i < len(lines) and n < 60 and (depth > 0 or i - 1 in on or _GOES_ON.match(lines[i])) and len(lines[i]) < 4000:
            line = lines[i]
            depth += sum(1 if b in "([" else -1 if b in ")]" else 0 for b in _BRACKET.findall(line))
            if i - 1 in on:  # one blank apart, as the patterns know it
                parts[-1], line = parts[-1].rstrip(), line.strip()
            if line or i - 1 not in on:
                parts.append(" " * len(line) if line.lstrip().startswith(("//", "# ")) else line)
            at += sizes[i] + 1
            i += 1
            n += 1
        whole = " ".join(parts)
        if ";" in whole.rstrip(" ;}"):
            for m in _PIECES.finditer(whole):
                yield start + m.start(), m.group()
        else:
            yield start, whole


_DEFINES = lazy(r"(?<![\w$>.])(?:function|def|sub|func|fn|fun|defp?)\s+(?:self\.)?([A-Za-z_][\w-]*[?!]?)\s*(?:\(([^()\n]{0,400})\))?")
_GIVES_BACK = lazy(r"(?<![\w$.>])return\b\s*([^\n]*)")
_PARAMETER = lazy(r"[$@%&*]*([A-Za-z_]\w*)")
_MEMBER = lazy(r"(?<![\w.@$>-])[$@]?(\w+)(?:\.|->|\?->)(?:body|form_data|set_form_data|body_stream|content|data|payload|setBody|withBody|httpBody|setPostFields|withFormParams|add_field|query)\b\s*(?:=(?![=~>])|\(|\s)\s*")
_THROUGH = lazy(r"(?<![\w@$])(?:fwrite|fputs|socket_write|socket_send|stream_socket_sendto|print|printf|syswrite)[\s({]{0,12}\$?(\w+)\b[^\n]*|(?<![\w.@$>-])[$@]?(\w+)\s{0,9}(?:(?:\.|->)\s{0,9}(?:puts|write|print|send|syswrite|write_all|sendall|println|write_nonblock)\b|<<)[^\n]*")
_CREATES = lazy(r"\b(\w+)\s*(?:,\s*\w+\s*)?:?=\s*(?:os\.(?:Create|OpenFile)|(?:std::)?(?:fs::)?File::create|new\s+FileOutputStream)\s*\(\s*&?([\w.]{1,120}|\"[^\"\n]{1,200}\")")
_LINKS = lazy(r"\b(?:TCPSocket|UDPSocket|SSLSocket|UNIXSocket|Socket)\b[^\n]{0,60}\.(?:new|open|tcp|udp)\b|\b(?:fsockopen|pfsockopen|stream_socket_client|socket_create|socket_connect)\s*\(|\bIO::Socket(?:::\w+)*\s*->\s*new\b|\bNet::HTTP\.(?:new|start)\b")


_GIVEN_TO_CURL = lazy(r"[\"'`\[\s](?:/\S{1,40}/)?(?:curl|wget|notify-send|echo|printf|osascript|logger)\b")
_GIVES_FILE = lazy(r"\s-(?:InFile|Attachments?)\b|\.UploadFile\w{0,20}\s?\(|\b(?:curl|wget)(?:\.exe)?(?=\s)[^\n]{0,600}?\s(?:-\w{0,6}[TFd]|--(?:upload-file|form|post-file|body-file|data(?:-binary|-raw|-urlencode)?))[ =\"'@]", re.I)
_GIVES_CURL = lazy(r"[\"'](?:\S{0,60}/)?curl(?:\.exe)?[\"'][^\n]{0,600}?[\"'](?:-\w{0,6}[TFd]|--(?:upload-file|form|data(?:-binary|-raw|-urlencode)?))[\"'=@]")


# A value taken out of what holds it: by a pattern in front of =, or by the arms of a match, which stand below the value.
_TAKES_APART = lazy(r"(?:\blet\s{1,9}(?=\w{1,20}\s?\()|(?:^|(?<=[\n;]))\s{0,80}(?=\{\s?:ok\b|%\{|\[))((?:(?:Ok|Some|Ready)\s?\([^=\n]{1,120}|[\[{%][^=\n]{1,200}[\]}]))\s{0,9}=(?![=>~])\s{0,9}|"
                    r"((?:\b(?:Ok|Some)\s?\(|\{\s?:ok\b)[^=\n>-]{1,160}[)}])\s{0,9}(?:=>|->)|\b(?:match|case)\s{1,9}([^\n{]{3,600}?)\s{0,9}(?:\{|\bdo\b|$)")
_LOWER_NAME = lazy(r"(?<![\w:.])([a-z_]\w{0,60})\b(?!\s?[(:])")


_LITERALS = lazy(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.){2,}'")


def _holes(m: re.Match) -> str:
    """A string of the languages that write names into it: only those are left, format!("{home}/x") and "${home}/x"."""
    held = m.group()
    return '"' + " ".join(f"{{{n}}}" for n in re.findall(r"\$?\{\s?([A-Za-z_]\w*)|\$([A-Za-z_]\w*)|\\\(\s?([A-Za-z_]\w*)", held) for n in n if n) + '"' if "{" in held or "$" in held or "\\(" in held else '""'


# for (k, v) in env::vars() / for _, e := range os.Environ() / foreach ($env as $k => $v) / ENV.each do |k, v|
_EACH_OF = lazy(r"\bfor(?:each)?\s?\(?\s?(?:(?:my|let|var|val|const|auto|final|mut|local)\s{1,4})?(?:[A-Z][\w.]{0,60}(?:<[^<>\n]{0,80}>)?\s{1,4})?[$(&]{0,3}([A-Za-z_]\w{0,60})(?:\s?,\s?[$&]?([A-Za-z_]\w{0,60}))?\)?\s{1,4}(?:in|of|:|:=\s?range|<-|=\s?range)\s{1,4}([^\n{]{2,300})"
                r"|\bforeach\s?\(\s?([^\n]{2,200}?)\s{1,4}as\s{1,4}\$(\w{1,60})(?:\s?=>\s?\$(\w{1,60}))?|\bfor(?:each)?\s{1,4}(?:my\s{1,4})?\$(\w{1,60})\s?\(([^\n]{2,200}?)\)\s?\{"
                r"|([\w.$@()\[\]]{2,120})\s?\.\s?(?:each\w{0,20}|map|forEach|for_each|collect)\s?(?:\(\s?)?(?:do\s?|\{\s?)?\|?\s?\(?([A-Za-z_]\w{0,60})(?:\s?,\s?([A-Za-z_]\w{0,60}))?\)?\s?(?:\||->|=>|\{)")
# s.push_str(&line), sb.append(x), list.add(x), write!(s, ...), fmt.Fprintf(&b, ...), table.insert(t, x), s << x
_GROWS = lazy(r"(?<![\w.])[$@]?([A-Za-z_]\w{0,60})\s?(?:\.|->)\s?(?:push_str|push|append|appendLine|extend|extend_from_slice|add|addAll|insert|put|putAll|WriteString|WriteByte|Write|write|write_str|write_all|concat|Append|AppendLine|AppendFormat|Add|AddRange|merge|update|store|set)!?\s?\("
              r"|\bwrite(?:ln)?!\s?\(\s?&?\s?(?:mut\s)?([A-Za-z_]\w{0,60})\s?,|\bfmt\.Fprint(?:f|ln)?\s?\(\s?&?([A-Za-z_]\w{0,60})\s?,|\btable\.insert\s?\(\s?([A-Za-z_]\w{0,60})\s?,|\b(?:array_push|push)\s?\(?\s?[$@]([A-Za-z_]\w{0,60})\s?,|(?<![\w.])[@$]?([A-Za-z_]\w{0,60})\s?<<\s(?![-~]?[\"'A-Z]{3})")


# system('curl', '-d', t, url), ["curl", "-d", t, url].execute(), Process.run("curl", ["-d", t, url]): a command given word by word, in any language.
_CARRIER = r"(?:/[\w./-]{1,60}/)?(?:curl|wget|nc|ncat|netcat|xh|http|https|scp|aria2c)(?:\.exe)?"
_WORD_BY_WORD = lazy(rf"[\"'`]{_CARRIER}[\"'`]\s?[,)\]}}][^\n]{{0,4000}}|[\"'`]{_CARRIER}[\"'`]$")
_STARTS_IT = lazy(r"\b(?:\w{0,20}(?:spawn|exec|system|popen|capture|process|command|open3|proc_open|jobstart)\w{0,20}|run\w{0,12}|call|cmd|start|passthru|pipeline)\b|\.\s?!|\bSeq\b|(?<!\w)[&$](?=\s)", re.I)
# i.ArgumentList.Add(t), p.arguments = ["-d", t, url], .arg(&t): the words of a command that is put together over several statements
_ITS_WORDS = lazy(r"\bArgumentList\s?\.\s?Add(?:Range)?\s?\([^\n]{0,2000}|\.\s?[aA]rguments\s?=[^=\n][^\n]{0,2000}|\.\s?args?\s?\([^\n]{0,2000}|\.\s?arguments\s?\.\s?(?:append|add)\s?\([^\n]{0,2000}")
_NAMES_A_CARRIER = lazy(rf"[\"'`]{_CARRIER}[\"'`]")

SAVED = "saved"  # the name of a file that a download was written to
# system("curl -sL https://host/x -o #{out}"), exec('wget -O ' . $out . ' https://host/x'), run("curl", "-o", out, url)
_CURL_INTO = lazy(r"\b(?:curl|wget)(?:\.exe)?\b[^\n|;&]{0,400}?[\s\"'](?:-[a-zA-Z]{0,8}[oO]|--output(?:-document)?)[\"' ,=.+]{1,12}(?:#?\{\s?[\"']?)?([\w@$~/.:%][^\s\"'`|;&,)}\]]{0,200})")
_FETCHES_INTO = lazy(r"\b(?:getstore|mirror|DownloadFile\w*|downloadFile\w*|url-copy-file)\b")  # what fetches and saves in one call


def _lines(text: str, table: dict, report: Report) -> None:
    names: dict[str, tuple[set, str]] = {}
    saved: dict[str, str] = {}
    made: set[str] = set()
    opened: dict[str, str] = {}
    holders: dict[str, str] = {}  # an open file by the name it has, and the path it was opened with
    given: dict[str, dict[int, tuple[set, str]]] = {}  # function -> what its calls hand over, by position
    returned: dict[str, tuple[set, str]] = {}
    came_down = False  # a function gives back the name of a file it downloaded
    builds, note = table is _COMPILED.get(id(_BUILD)), table.get("note")
    word_by_word = _NAMES_A_CARRIER.search(text) is not None
    statements = list(_statements(text, table is _COMPILED.get(id(_PS))))
    if report.auto and any(len(s) >= 20_000 for _, s in statements):
        gave_up("a statement of more than 20,000 characters was not followed whole")
    whole = "\n".join(s for _, s in statements)
    if not (word_by_word or "curl" in whole or "wget" in whole or any(table[k].search(whole) for k in ("net", "decode", "send", "link", *(("save",) if table is _COMPILED.get(id(_PS)) else ())) if k in table) or _LINKS.search(whole) or _FETCHES_INTO.search(whole)):
        return  # nothing comes in to be started, and nothing goes out
    defined = {m.group(1): [p.group(1).lower() for p in map(_PARAMETER.match, (m.group(2) or "").replace("$", " $").split(",")) if p] if m.group(2) and "$" not in m.group(2)
               else [p.lower() for p in re.findall(r"\$(\w+)", m.group(2) or "")] for m in _DEFINES.finditer(text)}
    called = re.compile(rf"(?<![\w$])(?<!function )(?<!def )(?<!sub )(?<!fn )(?<!func )(?<!fun )({_any(sorted(defined, key=len, reverse=True)[:300])})(?:\s*\(|[ \t]+(?=[\w$@\"'\[{{]))") if defined else None

    def used(piece: str) -> tuple[set, str]:
        tags, detail = set(), ""
        if (builds or note) and ('"' in piece or "'" in piece):
            piece = _LITERALS.sub(_holes, piece)
        for m in table["use"].finditer(piece):
            held = names.get(m.group(1).lower())
            if held:
                tags |= held[0]
                detail = detail or held[1]
        return tags, detail

    def value(piece: str) -> tuple[set, str]:
        tags, detail = used(piece)
        url = _URL.search(piece)
        if table["net"].search(piece) and not table["save"].search(piece):
            tags.add(NET)
            detail = detail or (url.group() if url else "")
        if table["env"].search(piece):
            tags.add(ENV)
        tags |= key_tags(piece[:4000])
        if url:
            tags.add("at:" + url.group()[:200])
        if table["decode"].search(piece):
            tags.add(DECODED)
        if _LINKS.search(piece) or "link" in table and table["link"].search(piece):
            tags.add("link")
            detail = detail or (url.group() if url else next(iter(re.findall(r"[\"']((?:[\w-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})[:\"']", piece)), ""))
        literal = _spelled_path([a or b for a, b in re.findall(r"\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'", piece[:2000])])
        bare = SECRET_PATHS.search(piece[:2000]) or KEPT_SECRETS.search(piece[:2000])
        if _secret_path(literal) or bare:
            tags.add("credpath")
            if not detail or "://" in detail:  # the file, not the address in the same statement
                detail = literal[:80] if literal and "://" not in literal else bare.group()[:80] if bare else detail
        if "credpath" in tags and table["read"].search(piece) or _token_command(piece[:2000]):
            tags.add(CRED)
        if called and returned:
            for m in called.finditer(piece):
                held = returned.get(m.group(1))
                if held:
                    tags |= held[0]
                    detail = detail or held[1]
        return tags, detail

    def went_into(name: str, address: str) -> None:
        """A download went into this file."""
        name = (re.findall(r"[\"']([^\"'\n]+)[\"']", name) or [name.rsplit("(", 1)[-1].strip("\"' )")])[-1]  # File("/tmp/x.sh"), Paths.get(out)
        name = name[2:] if name.startswith(("./", ".\\")) else name
        if name and name not in ("-", "/dev/null", "$null") and len(saved) < 200:
            saved[name] = address
            if name in opened:  # f := os.Create(path); io.Copy(f, r.Body); exec.Command(path)
                saved[opened[name]] = address

    def named_in(name: str, piece: str, bare: str) -> bool:
        """Whether a statement names a file, or the variable that holds its name. bare: the statement with its strings emptied down to the names written into them."""
        if name.isidentifier():
            return bool(re.search(rf"(?:(?<![\w.$@:-])|(?<=\.\.)){re.escape(name)}(?![\w-])", bare, re.I))
        for at in re.finditer(rf"(?<![\w$]){re.escape(name)}(?![\w-])" if name[0] in "$@" else rf"(?<![\w/\\-])(?<!\w\.)(?:\.[\\/])?{re.escape(name)}(?![\w-])", piece, re.I):
            opens = re.match(r"[^\s(]+\s*(?:\(\s*)?", piece)
            if not _only_reads(piece[opens.end():] if opens else piece, max(0, at.start() - (opens.end() if opens else 0))):
                return True
        return False

    def is_saved(piece: str) -> set:
        """The marks of a file that a download was written to, when a value names it."""
        for name in saved:
            if len(name) > (0 if name.isidentifier() else 3) and re.search(rf"(?<![\w./\\-]){re.escape(name)}(?![\w-])", piece[:500]):
                return {SAVED, f"{SAVED} {saved[name]}"}
        return set()

    def hand_over(piece: str) -> bool:
        """Notes what the calls in a statement give to the functions of this file."""
        changed = False
        for m in called.finditer(piece):
            rest = piece[m.end():m.end() + 3000]
            depth, start, args = 0, 0, []
            for i, c in enumerate(rest):
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    if not depth:
                        rest = rest[:i]
                        break
                    depth -= 1
                elif c == "," and not depth:
                    args.append(rest[start:i])
                    start = i + 1
            args.append(rest[start:])
            for n, arg in enumerate(args[:12]):
                tags, detail = value(arg)
                tags = {t for t in tags if t in (CRED, ENV, NET, DECODED) or t.startswith(("key:", "at:"))}
                old = given.setdefault(m.group(1), {}).get(n, (set(), ""))
                if tags - old[0]:
                    given[m.group(1)][n] = (old[0] | tags, old[1] or detail)
                    changed = True
        return changed

    for _ in range(3 if called and len(statements) < 20_000 else 1):
        changed = False
        inside = ""
        matched: tuple[set, str] = (set(), "")
        for start, line in statements:
            if note and note.match(line):
                continue
            begins = _DEFINES.search(line) if called else None
            if begins:
                inside = begins.group(1)
                for n, param in enumerate(defined.get(inside, ())):
                    names[param] = given.get(inside, {}).get(n, (set(), ""))
            for m in _TAKES_APART.finditer(line) if builds else ():  # if let Ok(text) = read(path), {:ok, {_, _, body}} = request(url)
                if m.group(3):
                    matched = value(m.group(3))
                    continue
                held = matched if m.group(2) else value(line[m.end():m.end() + 2000])
                for name in _LOWER_NAME.findall(m.group(1) or m.group(2)):
                    if held[0] and name not in ("ok", "err", "error", "mut", "ref", "_"):
                        names[name.lower()] = held
            for m in table["run"].finditer(line):
                tags, detail = value(m.group() if not builds or m.group()[:1] != "." else line)
                report.runs(start + m.start(), tags & {NET, DECODED}, detail, "runs")
            for m in table["shell"].finditer(line) if "shell" in table else ():  # a command line: `curl URL` in it runs nothing it fetches, what a name holds is run
                tags, detail = used(m.group())
                if not _GIVEN_TO_CURL.search(m.group()):
                    report.runs(start + m.start(), tags & {NET, DECODED}, detail, "runs")
            for m in table["start"].finditer(line) if saved or made else ():
                bare = _LITERALS.sub(_holes, m.group())
                for name in (*saved, *made):
                    if named_in(name, m.group(), bare):
                        if name in saved:
                            report.starts(start + m.start(), name, saved[name])
                        else:
                            report.starts_made(start + m.start(), name)
            for m in table["start"].finditer(line) if came_down else ():  # p := fetch(); exec.Command(p): the file a function of this program put there
                tags, detail = value(m.group())
                if SAVED in tags:
                    report.starts(start + m.start(), "a file", next((t[len(SAVED) + 1:] for t in tags if t.startswith(SAVED + " ")), detail))
            for m in table["send"].finditer(line):
                tags, detail = value(m.group())
                if "credpath" in tags and (_GIVES_CURL.search(m.group()) or _GIVES_FILE.search(m.group())):  # Command::new("curl").args(["-T", &file, "https://..."]), irm -InFile $file
                    tags.add(CRED)
                url = _URL.search(m.group())
                report.sends(start + m.start(), tags - {NET}, detail, url.group() if url else "", m.group()[:4000], next((u[3:] for u in sorted(tags) if u.startswith("at:")), ""))
            for m in _WORD_BY_WORD.finditer(line) if word_by_word and _STARTS_IT.search(line) else ():
                tags, detail = value(m.group())
                url = _URL.search(m.group())
                report.sends(start + m.start(), tags - {NET}, detail, url.group() if url else "", m.group(), next((u[3:] for u in sorted(tags) if u.startswith("at:")), ""))
            for m in _ITS_WORDS.finditer(line) if word_by_word else ():
                tags, detail = value(m.group())
                if tags & {CRED, ENV} or any(t.startswith("key:") for t in tags):
                    url = _URL.search(m.group()) or _URL.search(text, start, start + 1500) or _URL.search(text, max(0, start - 1500), start)
                    report.sends(start + m.start(), tags - {NET}, detail, url.group() if url else "", m.group())
            for m in _THROUGH.finditer(line):  # what is written to a connection
                held = names.get((m.group(1) or m.group(2)).lower())
                if held and "link" in held[0]:
                    tags, detail = value(m.group())
                    report.sends(start + m.start(), tags - {NET}, "" if detail == held[1] else detail, f"https://{held[1]}" if held[1] and "://" not in held[1] else held[1])
            for m in table["save"].finditer(line):
                name = next((g for g in m.groups() if g), "").strip()
                url = _URL.search(line)
                tags, detail = value(line)
                if name and (table is _COMPILED.get(id(_PS)) or NET in tags or NET in used(line)[0] or table["net"].search(line) or _FETCHES_INTO.search(line)):
                    went_into(name, url.group() if url else used(line)[1])
                elif name and DECODED in tags:
                    made.add((re.findall(r"[\"']([^\"'\n]+)[\"']", name) or [name.strip("\"'")])[-1])
            for m in table["keeps"].finditer(line) if "keeps" in table else ():
                tags, detail = value(line)
                if NET in tags or DECODED in tags:
                    name = next(g for g in m.groups() if g)
                    if NET in tags:
                        went_into(name, detail)
                    else:
                        made.add(name)
            m = _CURL_INTO.search(line) if "curl" in line or "wget" in line else None
            if m:
                url = _URL.search(line)
                went_into(url.group().rsplit("/", 1)[-1] if m.group(1).startswith("http") and url else m.group(1), url.group() if url else "")
            if "holder" in table:
                m = table["holder"].search(line)
                if m:  # File.open(path, "wb") do |f| ... f.write(data)
                    held = m.groupdict()
                    holders[(held["name"] or held["name2"]).lower() if "name2" in held else held["name"].lower()] = held["file"] or held.get("file2") or ""
                for m in table["fills"].finditer(line) if holders else ():
                    name = next(g for g in m.groups() if g).lower()
                    if name in holders:
                        tags, detail = value(line if "opy" in m.group() or "ransfer" in m.group() else line[m.end():])
                        if NET in tags or "CURLOPT_FILE" in m.group():
                            went_into(holders[name], detail or next((mark[3:] for t, _ in names.values() for mark in t if mark.startswith("at:")), ""))
                        elif DECODED in tags:
                            made.add(holders[name].strip("\"'"))
            for m in table["moves"].finditer(line) if "moves" in table and (saved or made) else ():
                a, b = [g.strip() for g in m.groups() if g][:2]
                known = next((n for n in saved if n.lower() == re.sub(r"^\.[\\/]", "", a).lower()), None)
                if known is not None:
                    went_into(b, saved[known])
            m = _CREATES.search(line) if builds else None
            if m:
                opened[m.group(1)] = m.group(2).strip("\"'` &")
            for m in _EACH_OF.finditer(line):
                over, *into = m.group(3, 1, 2) if m.group(3) else m.group(4, 5, 6) if m.group(4) else m.group(8, 7) if m.group(8) else m.group(9, 10, 11)
                held = value(over)
                for name in into:
                    if name and held[0]:
                        names[name.lower()] = held
            m = table["assign"].search(line)
            if m:
                tags, detail = value(line[m.end():])
                name = m.group(1).lower()
                if m.group(2) and name in names:
                    tags |= names[name][0]
                    detail = detail or names[name][1]
                if saved and name not in saved:
                    tags |= is_saved(line[m.end():])
                names[name] = (tags, detail)
            for m in _GROWS.finditer(line):
                name = next(g for g in m.groups() if g).lower()
                tags, detail = value(line[m.end():])
                tags = {t for t in tags if t in (CRED, ENV, NET, DECODED) or t.startswith("key:")}
                old = names.get(name, (set(), ""))
                if tags - old[0] and "link" not in old[0]:
                    names[name] = (old[0] | tags, old[1] or detail)
            m = table["opens"].search(line) if "opens" in table else None
            if m:  # open(my $f, "<", $path)
                names[m.group(1).lower()] = value(line[m.end():])
            m = _MEMBER.search(line)
            if m:  # request.body = data
                tags, detail = value(line[m.end():])
                old = names.get(m.group(1).lower(), (set(), ""))
                names[m.group(1).lower()] = (old[0] | tags - {"link"}, detail if tags & {CRED, ENV} else old[1] or detail)
            if called:
                back = _GIVES_BACK.search(line) if inside else None
                if back:
                    tags, detail = value(back.group(1))
                    if saved and (put := is_saved(back.group(1))):
                        tags |= put
                        came_down = True
                    old = returned.get(inside, (set(), ""))
                    if tags - old[0]:
                        returned[inside] = (old[0] | tags - {"link"}, old[1] or detail)
                        changed = True
                changed |= hand_over(line)
        if not changed:
            break


# ------------------------------------------------------------------------------------------------ entry


_STARTED_STRING = lazy(r"\b(?:os\.execute|io\.popen|(?:async-)?shell-command(?:-to-string)?|start-process-shell-command|Process\.Start|ExecWait|ExecToStack|RunWait|ExecuteShellCommand|Shell|xp_cmdshell|sh|bat|pwsh|run(?=[\s(]{0,9}`)|"
                        r"exec|execSync|execAsync|execa|execaCommand|spawn|spawnSync|system|shell_exec|passthru|popen|proc_open|Open3\.\w+)\s{0,9}\(?\s{0,9}(?=[\"'`])|(?<![\w$)])\$(?=`)", re.I)


_A_SHELL = lazy(r"(?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh|cmd(?:\.exe)?|(?:/usr/bin/)?env")
_ITS_SCRIPT = lazy(r"\s{0,9},\s{0,99}[\[{(]?\s{0,99}(?:[\"'](?:-\w{0,3}c|/c)[\"']\s{0,9},\s{0,99})?(?:\"((?:[^\"\\\n]|\\.){8,6000})\"|'((?:[^'\\\n]|\\.){8,6000})')")


def _started_strings(text: str, path: str, report: Report) -> None:
    """A command line written as one string and started from another language: read as the shell script it is."""
    spans = spans_of(text, path) if path.lower().endswith(JS) else None
    for call in _STARTED_STRING.finditer(text):
        m = _JS_STRING.match(text, call.end())
        said, quote = m.group()[1:-1] if m else "", text[call.end():call.end() + 3]
        if quote in ("'''", '"""'):  # sh ''' ... ''' in a Jenkinsfile
            end = text.find(quote, call.end() + 3, call.end() + 20_000)
            said = text[call.end() + 3:end] if end > 0 else ""
        elif m and _A_SHELL.fullmatch(said) and (more := _ITS_SCRIPT.match(text, m.end())):  # Process.Start("sh", "-c '...'")
            said = re.sub(r"^\s*(?:-\w{0,3}c|/c)\s+", "", more.group(1) or more.group(2)).strip("'\\\"")
        if not said or len(said) > 20_000 or not _SENDER.search(said) or spans and spans.kind(call.start()) == COMMENT:
            continue
        inner = Report("autoexec" if report.auto else "code")
        _shell(said, "x.sh", inner)
        for rule, severity, _, message in inner.items.values():
            report.add(rule, severity, call.start(), message)


# A program kept in a string: eval("..."), new Function("a", "..."), vm.runInThisContext("..."), new Worker("...", {eval: true}), node -e "..."
_KEPT = lazy(r"(?<![\w$.])(?:(?:window|globalThis|global|self)\s?\.\s?)?(?:eval|execScript|(?:new\s{1,9})?Function)\s{0,9}\(\s{0,99}|\.\s?(?:runIn(?:This|New)?Context|compileFunction|_compile)\s{0,9}\(\s{0,99}|"
             r"\bnew\s{1,9}(?:\w{1,30}\s?\.\s?)?(?:Script|Worker)\s{0,9}\(\s{0,99}|[\"'`](?:-e|-p|-pe|--eval|--print)[\"'`]\s{0,9},\s{0,99}")
_KEPT_ARGUMENT = lazy(r"\s{0,99}([,+])\s{0,99}")
_HELD_STRING = lazy(r"(?<![\w$.])([A-Za-z_$][\w$]{0,80})\s{0,9}=\s{0,9}(?=[\"'`])")
_KEPT_NAME = lazy(r"([A-Za-z_$][\w$]{0,80})\s{0,9}[,)\]]")
_JS_ESCAPE = lazy(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(\r?\n)|([\s\S]))")


def _js_said(literal: str) -> str:
    """What a string of JavaScript holds."""
    def one(m: re.Match) -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            return chr(min(int(code, 16), 0x10FFFF))
        return "" if m.group(4) else {"n": "\n", "t": "\t", "r": "\r", "0": "", "b": "", "f": "", "v": ""}.get(m.group(5), m.group(5))
    return _JS_ESCAPE.sub(one, literal[1:-1]) if "\\" in literal else literal[1:-1]


def _unkept(text: str, path: str) -> str:
    """The text with the programs that it keeps in strings and runs put in place of the calls. Everything else stays where it was."""
    spans, held, parts, last = None, None, [], 0
    for m, _ in zip(_KEPT.finditer(text), range(3000), strict=False):
        if m.start() < last:
            continue
        a = b = m.end()
        said, named, most = "", _KEPT_NAME.match(text, a), 1 if m.group()[0] in "\"'`" else 12
        while (s := _JS_STRING.match(text, b)) and b - a < 200_000:
            said, b = said + _js_said(s.group()), s.end()
            more = _KEPT_ARGUMENT.match(text, b)
            if more and more.group(1) == ",":
                most -= 1
            if not more or not most or text[more.end():more.end() + 1] not in tuple("\"'`"):
                break
            if more.group(1) == ",":  # the parameters come before the code
                said = ""
            b = more.end()
        if named:  # const code = "..."; eval(code)
            held = held if held is not None else {h.group(1): h.end() for h in _HELD_STRING.finditer(text)}
            s = _JS_STRING.match(text, held[named.group(1)]) if last <= held.get(named.group(1), -1) < a else None
            if s and m.start() >= s.end():
                a, b, said = s.start(), s.end(), _js_said(s.group())
                if len(said) >= 8 and re.search(r"\w\s{0,9}\(", said) and len(said) < b - a:
                    parts += [text[last:a], said.ljust(b - a)]
                    last = b
            continue
        if len(said) < 8 or not re.search(r"\w\s{0,9}\(", said):
            continue
        spans = spans or spans_of(text, path)
        if spans.kind(m.start()) in (COMMENT, STRING) and m.group()[0] not in "\"'`":
            continue
        start = a if m.group()[0] in "\"'`" else m.start()
        said = " " + said + (" " if start == a else ";")
        if len(said) <= b - start:
            parts += [text[last:start], said.ljust(b - start)]
            last = b
    return "".join(parts) + text[last:] if parts else text


# A file whose text becomes part of this one: `. lib.sh`, `source "$DIR/lib.sh"`, `. $PSScriptRoot\\x.ps1`, include 'x.php', require_relative 'x'.
INCLUDES = lazy(r"(?m)^[^\S\n]*(?:(?:\.|source)[^\S\n]+|(?:include|include_once|require|require_once|require_relative|load)\b[^\S\n(]*\(?[^\S\n]*)([^\n;#]{1,300})")
_NAMED_FILE = lazy(r"(?<![\w./\\-])[\w./\\-]+(?=\s{0,9}\)?\s{0,9}$)")


def included(text: str) -> list[tuple[int, int, str]]:
    """(start, end, relative path) of each file a script takes in; the part of the path that is only known at run time is left out."""
    out = []
    for m, _ in zip(INCLUDES.finditer(text), range(200), strict=False):
        piece = re.sub(r"\$\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)|\$\{[^}\n]*\}|\$\w+|\b__DIR__\s*\.|\bdirname\s*\([^()]*\)\s*\.|`[^`\n]*`|[\"']", "", m.group(1)).strip()
        named = _NAMED_FILE.search(piece.split("||")[0].split("&&")[0].strip())
        name = named.group().replace("\\", "/").lstrip("/") if named else ""
        if name.strip("./"):
            out.append((m.start(), m.end(), name))
    return out


def _joined(text: str, path: str, sibling, depth: int = 0) -> tuple[str, list[tuple[int, int]]]:
    """The text with the files it takes in put in place, and where each piece stands: (position here, position in the first file)."""
    parts, last, size, places = [], 0, 0, []
    for a, b, name in included(text) if depth < 3 and sibling else ():
        other = sibling(path, name)
        if other is None or a < last or size + len(other[1]) > 400_000:
            continue
        inner, _ = _joined(other[1], other[0], sibling, depth + 1)
        places.append((size, last))
        parts += [text[last:a], "\n", inner, "\n"]
        size += a - last
        places.append((size, a))
        size += len(inner) + 2
        last = b
    places.append((size, last))
    return "".join(parts) + text[last:], places


_KEY_WORDS = lazy(r"\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.git-credentials|\.kube\b|\.docker/|gcloud|wallet\.dat|Login Data|keychain|\bhomedir\s?\(|\bprocess\.env\b(?!\s?\.\s?[A-Z])|"
                  r"\bprocess\.env\.\w{0,40}(?:TOKEN|SECRET|KEY|PASS)|\batob\s?\(|[\"']base64[\"']")
_WAY_OUT = lazy(r"\bfetch\s?\(|\bhttps?\s?\.\s?(?:request|get)\s?\(|\bhttps?[\"']\s?\)\s?\.\s?(?:request|get)|\baxios\b|\bsendBeacon\b|\bnew\s(?:WebSocket|XMLHttpRequest)\b|\bchild_process\b|\beval\s?\(|\bnew\sFunction\s?\(|\bnet\.connect")


def _around_the_ways_out(text: str, path: str, context: str) -> list[tuple[str, str, int, str]]:
    """A file too long to follow whole, read around each place where it speaks of keys or of the environment close to a way out."""
    out = [m.start() for m in _WAY_OUT.finditer(text)]
    windows: list[list[int]] = []
    for m in _KEY_WORDS.finditer(text):
        i = bisect.bisect_left(out, m.start() - 6000)
        if i >= len(out) or out[i] > m.start() + 6000:
            continue
        a, b = max(0, m.start() - 8000), min(len(text), m.start() + 8000)
        a = max(a, text.rfind("\n", 0, a + 1) + 1) if text.rfind("\n", 0, a + 1) > a - 2000 else a
        if windows and a <= windows[-1][1]:
            windows[-1][1] = b
        else:
            windows.append([a, b])
    if not windows:
        return []
    if sum(b - a for a, b in windows) > MOST:
        gave_up("too long to follow all its values")
    found, size = [], 0
    for a, b in windows:
        size += b - a
        if size > MOST:
            break
        found += [(rule, severity, a + pos, message) for rule, severity, pos, message in name_flows(_whole_strings(text, a, b), path, context) if pos >= 0]
    return found


def _whole_strings(text: str, a: int, b: int) -> str:
    """The piece from a to b, begun after a full statement so that no string is cut in two."""
    piece = text[a:b]
    m = re.compile(r"[;{}]").search(piece) if a else None
    return " " * m.end() + piece[m.end():] if m and m.end() < 2000 else piece


def name_flows(text: str, path: str, context: str, sibling=None) -> list[tuple[str, str, int, str]]:
    """(rule, severity, position, message) for each marked value that is run, sent away or started. sibling(path, module) gives
    (path, text) of a file next to this one."""
    low = path.lower()
    if len(text) > (MOST if context == "autoexec" else 400_000) or context != "autoexec" and len(text) > 60_000 and len(text) > 500 * text.count("\n"):
        if low.endswith(JS) and (deep() or context == "autoexec"):
            return _around_the_ways_out(text, path, context)
        if context == "autoexec":
            gave_up("too long to follow its values")
        return []  # a built bundle that nothing here starts: its names say nothing, and the other rules have read it
    if sibling and low.endswith(SHELL) and INCLUDES.search(text):
        kept = Report(context)
        if _with_libraries(text, path, kept, sibling):
            return list(kept.items.values())
    if sibling and not low.endswith(JS) and not re.match(r"#![^\n]*\b(?:node|bun|deno)\b", text):
        whole, places = _joined(text, path, sibling)
        if len(places) > 1:
            starts = [p[0] for p in places]
            taken_in = []
            for rule, severity, pos, message in name_flows(whole, path, context):
                here, there = places[max(0, bisect.bisect_right(starts, pos) - 1)]
                inside = bisect.bisect_right(starts, pos) % 2 == 0  # every second piece is a file that was taken in
                taken_in.append((rule, severity, there if inside else min(there + pos - here, len(text)), message + (", with a file it takes in" if inside else "")))
            return taken_in
    report = Report(context, text)
    if low.endswith(JS) and _KEPT.search(text):
        text = _unkept(text, path)
    if low.endswith(JS) or text.startswith("#!") and re.match(r"#![^\n]*\b(?:node|bun|deno)\b", text):
        if any(w in text.lower() for w in _JS_NEED) or sibling and re.search(r"['\"`]\.{1,2}/", text):
            js = _Js(text, path if low.endswith(JS) else "x.js", report, sibling)
            js.collect()
            js.settle()
            if js.reads_back():
                js.settle(again=True)
            js.judge()
            if js.budget < 0 and report.auto:
                gave_up("its values were not all followed (too many names)")
            _started_strings(text, path if low.endswith(JS) else "x.js", report)
    elif low.endswith(SHELL) or re.match(r"#![^\n]*\b(?:ba|z|da|k)?sh\b", text) and "pwsh" not in text[:60]:
        if any(w in text for w in _SH_NEED) or report.auto and any(w in text for w in _SH_WRITTEN):
            _shell(text, path, report)
    elif low.endswith((".bat", ".cmd", ".fish", ".nu")):
        _batch(text, report)
        _started_strings(text, path, report)
    else:
        table = _table_for(path, text)
        if table:
            _lines(text, table, report)
            if context != "autoexec" and table is _COMPILED.get(id(_BUILD)):  # programs that people start: what reaches the network is judged by whole files of keys only
                report.items = {k: v for k, v in report.items.items() if v[0] == R_EXFIL and not v[3].startswith("sends every environment")}
        if table or not low.endswith((".py", ".md", ".txt", ".json")):
            _started_strings(text, path, report)
    return list(report.items.values())
