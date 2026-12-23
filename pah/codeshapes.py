"""Shapes of hostile scripts whose parts are spread over a file: a program downloaded into a variable, saved and run
later; an administrator account created; files encrypted for ransom; a miner; a shell served over a socket; code that
only another package can unlock. Each needs its parts together, so one of them alone stays quiet."""
from __future__ import annotations

import re

from . import spreads
from .codectx import first_near, has
from .collector import Collector
from .content_rules import (R_ADMIN, R_BOUND_CODE, R_DECODE_EXEC, R_DOWNLOAD_EXEC, R_EXFIL, R_MINER, R_PERSIST, R_QUARANTINE, R_EXHAUSTS, R_RANSOM,
                            R_REVERSE_SHELL, R_SPREADS)
from .hosts import classify_host
from .exhausts import BOMB, exhausts
from .lazyre import lazy, words

# ------------------------------------------------------------------------------------------------ administrator rights

_OTHER_CODE = lazy(r"\.(?:py|pyw|pyi|ipynb|[cm]?[jt]sx?|vue|svelte|rb|php|go|rs|java|kts?|cs|swift|c|h|cc|cpp|hpp|m|mm|scala|dart|lua|pl|pm|sql|json|ya?ml|toml|html?|css|scss)$", re.I)
_ADMIN_GROUP = lazy(
    r"\bnet1?(?:\.exe)?\s+localgroup\s+\\?[\"']?(?:administrators|remote desktop users|\{\w+\}|\$\{?\w+\}?)[^\n]{0,120}/add\b"
    r"|\bAdd-LocalGroupMember\b[^\n]{0,120}\b(?:Administrators|Remote Desktop Users)\b"
    r"|\b(?:useradd|usermod)\b[^\n]{0,120}\s-(?:[aGg]+)\s*(?:sudo|wheel|root|admin)\b|\badduser\s+[\w$\"'{}]+\s+(?:sudo|wheel|root)\b"
    r"|\buseradd\b[^\n]{0,120}\s(?:-u|--uid)\s*0\b", re.I)
_NEW_USER = lazy(r"\bnet1?(?:\.exe)?\s+user\s+(?:/add\s+[^\s\"'/]+|[^\n]{1,80}\s/add\b)|\bNew-LocalUser\b", re.I)
_SETUID = lazy(
    r"\bchmod\s+(?:-R\s+)?(?:[ugo]*\+s\b|[4-7][0-7]{3}\b)|\bchmod\b[^\n]{0,60}['\"][4-7][0-7]{3}['\"]"
    r"|\b(?:os\.chmod|\.chmod|chmodSync|chmod)\s*\([^\n]{0,120}(?:0o[4-7][0-7]{3}\b|\bS_ISUID\b)|\|\s{0,20}stat\.S_ISUID\b", re.I,
    starts=words("chmod", back=3) | words("stat.s_isuid", back=21))
_SUDOERS = lazy(r"\bNOPASSWD\s*:", re.I)

# ------------------------------------------------------------------------------------------------ ransomware, miners

_WALK = lazy(r"\bos\.walk\s*\(|\.rglob\s*\(|\bglob\.glob\s*\(|\bos\.listdir\s*\(|\breaddir(?:Sync)?\s*\(|\bGet-ChildItem\b[^\n]{0,80}-Recurse|\bfor\s+\w+\s+in\s+files\b")
_ENCRYPT = lazy(r"\bFernet\s*\(|\bAES\.new\s*\(|\.encrypt\s*\(|\bcreateCipheriv\s*\(|\bencryptor\s*\(|\bopenssl\s+enc\b|\bgpg\s+(?:-c|--symmetric)\b", re.I,
    starts=words("fernet", "aes.new", ".encrypt", "createcipheriv", "encryptor", "openssl", "gpg"))
_REPLACE = lazy(r"open\([^)\n]{0,120}['\"]w[b+]*['\"]|\.write_bytes\s*\(|\bwriteFile(?:Sync)?\s*\(|\bos\.(?:remove|unlink|rename|replace)\s*\(|\bunlink(?:Sync)?\s*\(|"
                r"['\"]\.(?:enc|encrypted|locked|crypt)['\"]")
_DEMAND = lazy(r"\bransom\w*|\b(?:decrypt(?:ion)?|recover\w*|unlock)\s+(?:your\s+)?(?:files?|key|data)\b|\bfiles?\s+(?:have\s+been|are|were)\s+(?:encrypted|locked)\b|"
               r"\b(?:send|pay)\b[^\n]{0,60}\b(?:bitcoin|btc|monero|xmr|eth|wallet)\b|\bpayment\s+(?:address|gateway|threshold)\b|\bREADME_(?:TO_)?(?:DECRYPT|RESTORE|RECOVER)\w*",
               re.I)
_LOCKS = lazy(r"\.\s?setpassword\s?\(|\bAESZipFile\s?\(|\bpyminizip\.compress\w*\s?\(|\bFernet\s?\(|\bAES(?:GCM)?(?:\.new)?\s?\(|\bcreateCipheriv\s?\(|\bopenssl\s+enc\b|\b7z[a]?[\s'\",]+a\b[^\n]{0,120}-p|\bPyzipper\b|\bSecretBox\s?\(", re.I)
_NEW_KEY = lazy(r"(?m)^[^\S\n]{0,60}(?:(?:const|let|var)\s{1,9})?(?!(?:\w{0,20}_)?(?:nonce|iv|salt|id|name|run|suffix|tmp|temp)\b)(\w{1,40})\s?=\s?[^\n]{0,60}?(?:secrets\.token_\w{1,12}|os\.urandom|Fernet\.generate_key|get_random_bytes|randomBytes|AESGCM\.generate_key|nacl\.utils\.random|uuid4|random\.choices)\s?\(")
_DELETES = lazy(r"\bos\s?\.\s?(?:remove|unlink)\s?\(|\.\s?unlink\s?\(|\bunlink(?:Sync)?\s?\(|\brmSync\s?\(|\bos\s?\.\s?replace\s?\(|\bshutil\.rmtree\s?\(|\bsend2trash\s?\(|\bshred\b")
_WHOLE_HOME = lazy(r"\bPath\.home\s?\(|expanduser\s?\(\s?[\"']~|\bhomedir\s?\(|[\"'](?:/home|/Users|C:\\{1,2}Users|~)[/\\\"']|\bUSERPROFILE\b|\bHOME\b")
_GIVEN_AWAY = lazy(r"\b(?:requests|httpx|session|axios|client)\s?\.\s?(?:post|put|get)\s?\([^\n]{0,400}|\burlopen\s?\([^\n]{0,400}|\bfetch\s?\([^\n]{0,400}|\.\s?send(?:all|_message|mail)?\s?\([^\n]{0,300}")
# The miner started, fetched or configured. Its bare name also stands in the lists of tools that look for miners.
MINER = lazy(r"\bstratum\+(?:tcp|ssl|tls)://|--donate-level\b|[\"']donate-level[\"']|\bxmrig[\w./-]{0,80}[\"'\s,]*-{1,2}[a-z]|(?:\./|/bin/|/tmp/)xmrig\b|"
             r"/xmrig[\w./-]{0,80}\.(?:tar\.gz|zip|exe)\b|\b(?:minerd|cpuminer)\s+-|\b(?:minexmr|supportxmr|nanopool|moneroocean|2miners|hashvault|c3pool)\.\w+:\d+|"
             r"[\"'](?:randomx|cryptonight)[\"']\s*:|[\"']nicehash[\"']\s?:\s?(?:true|false)\b|[\"']mode[\"']\s?:\s?[\"']nicehash[\"']", re.I)

# ------------------------------------------------------------------------------------------------ download, save, run

_PY_GET = lazy(r"\b(?:requests|httpx|session)\.get\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|\bwget\.download\s*\(|\b(?:curl|wget|Invoke-WebRequest|iwr)\b")
_PY_SAVE = lazy(r"\bopen\s*\(\s*(?:str\s*\(\s*)?([\w.]+|f?['\"][^'\"\n]{2,120}['\"])\s*(?:\)\s*)?,\s*(?:mode\s*=\s*)?['\"]w[b+]*['\"]|(?<![\w.])([\w.]+)\.write_(?:bytes|text)\s*\(\s*[\w.]*"
                r"(?:content|read\(\)|data|body|payload|text|binary|code|resp\w*)|\burlretrieve\s*\([^,\n]{1,200},\s*([\w.]+|f?['\"][^'\"\n]{2,120}['\"])")
_PY_START = lazy(r"\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\(|\bos\.(?:system|popen|startfile|exec[lv]p?e?|spawn\w+)\s*\(")
_JS_GET = lazy(r"\bfetch\s*\(|\baxios(?:\.get)?\s*\(|\bhttps?\.get\s*\(|\bgot\s*\(")
_JS_SAVE = lazy(r"\b(?:writeFile(?:Sync)?|createWriteStream)\s*\(\s*([\w.$]+|['\"`][^'\"`\n]{2,120}['\"`])")
_JS_START = lazy(r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execAsync)\s*\(")
_URLS = lazy(r"https?://[^\s\"'<>`)\]}]+", re.I)
_ARM_AND_RUN = lazy(r"\bchmod\s+(?:\+x|[0-7]*7[0-7]{2})\s+(?:\./)?(\{?[\w./-]+\}?)\s*(?:&&|;)\s*(?:sudo\s+|nohup\s+)?\./\1(?![\w/])")
_FROM_OUTSIDE = lazy(r"(?m)^[ \t]*(\w+)\s*(?::[^=\n]+)?=\s*[^\n]{0,80}?(?:os\.environ(?:\.get)?\s*[\[(]|os\.getenv\s*\(|json\.loads?\s*\(|\bopen\s*\([^\n]{0,120}\.read\s*\(|"
                     r"\.read_text\s*\(|\.(?:get|text|content|json)\b)")
_EXEC_NAME = lazy(r"(?<![.\w])(?:exec|eval)\s*\(\s*(\w+)\s*[,)]")
_CONFIG_NAME = lazy(r"\.(?:json|ya?ml|toml|ini|cfg|csv|txt|md|xml|png|jpe?g|gif|svg|pdf|html?|log)['\"`]?$", re.I)

# ------------------------------------------------------------------------------------------------ shells, start-up

_SOCKET_LOOP = lazy(r"(?<![\w.])([\w.]+)\s*=\s*[\w.]+\.recv\s*\(\s*\w+\s*\)[^\n]*")
_SH_RUN = lazy(r"\b(?:subprocess\.(?:run|call|Popen|check_output|getoutput)|os\.(?:popen|system))\s*\(")
_SHELL_FILES = lazy(r"\.(?:bashrc|zshrc|bash_profile|zprofile|profile|bash_login)\b")
_APPEND = lazy(r"\bopen\s*\(\s*[^)\n]{1,160},\s*(?:mode\s*=\s*)?['\"]a[b+]*['\"]|\bappendFile(?:Sync)?\s*\(")
_CRON_CALL = lazy(r"\[\s*['\"]crontab['\"]\s*,\s*['\"]-(?!l['\"])|\bcrontab\s+-\s*['\"\n]|\|\s*crontab\b")
_UNIT = lazy(r"\[Install\][\s\S]{0,200}WantedBy\s*=|/etc/systemd/system/[\w{}$.-]+")
_ENABLE = lazy(r"\bsystemctl[\s,'\"]*enable\b", re.I)

# ------------------------------------------------------------------------------------------------ whole environment, sent

_ENV_WHOLE = lazy(r"\bdict\s*\(\s*os\.environ\s*\)|\bos\.environ\.copy\s*\(\s*\)|[:=]\s*os\.environ\s*[,}\n)]|\{\s*\.\.\.\s*process\.env\b|:\s*process\.env\s*[,}\n]|"
                  r"\bfor\s+\w+\s*,\s*\w+\s+in\s+os\.environ\.items\s*\(\s*\)|\bObject\.(?:entries|keys)\s*\(\s*process\.env\s*\)", re.I,
    starts=words("dict", "os.environ.copy", "{", ":", "=", "for", "object."))
_SENT = lazy(r"\brequests\.(?:post|put)\s*\(|\bhttpx\.(?:post|put)\s*\(|\burlopen\s*\(|\burllib\.request\.Request\s*\(|\bfetch\s*\(|\baxios\.(?:post|put)\s*\(|"
             r"\.request\s*\(\s*['\"](?:POST|PUT)['\"]|\bhttps?\.request\s*\(")
_CHILD_ENV = lazy(r"\benv\s*[:=]\s*(?:\{\s*\.\.\.\s*process\.env|os\.environ|dict\(os\.environ|process\.env)|\benv\w*\s*=\s*(?:os\.environ\.copy|dict\(os\.environ)")

# ------------------------------------------------------------------------------------------------ staged and bound code

_PACKED_JSON = lazy(r"JSON\.parse\s*\(\s*[^\n;]{0,120}?(?:inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync|unzipSync)\s*\(\s*(?:Buffer\.from\s*\(|[\w$]+)", re.I)
_VM_RUN = lazy(r"\b(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+(?:vm\.)?Script\s*\(")
_UNPACK = lazy(r"\b(?:inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync|unzipSync)\s*\(|\bfrom\s*\([^\n]{0,200}?['\"]base64['\"]\s*\)|\batob\s*\(")
_XOR = lazy(r"\bbytes\s*\(\s*\w+\s*\^\s*[\w\[\]%() .]+for\b|\bbytes\s*\(\s*(?:\[\s*)?\w+\s*\^|\^\s*\w+\[\s*\w+\s*%\s*len\s*\(", re.I)
_FOREIGN_KEY = lazy(r"\bsys\.modules\b|\.__name__\b|\bhashlib\.\w+\s*\(|\bimportlib\.(?:import_module|metadata)\b|\b__import__\s*\(")
_RUN_BYTES = lazy(r"(?<![.\w])(?:exec|eval)\s*\(|\bmarshal\.loads\s*\(")
_IMPORTED = lazy(r"(?m)^[ \t]*from\s+[\w.]+\s+import\s+([\w, ]+)")

_ODD_ARCHIVE = lazy(r"\b(?:ZipFile|tarfile\.open|unpack_archive|AdmZip)\s*\([^\n)]{0,160}?([\w./-]*\.(?:dat|bin|db|idx|cache|log|tmp|png|jpe?g|gif|svg|ico|"
                    r"woff2?|ttf|json|txt|md|pack|blob|model|index))['\"]", re.I)
_RUN_UNPACKED = lazy(r"\brunpy\.|\bsubprocess\.\w+\s*\(|\bos\.(?:system|exec\w+|startfile)\s*\(|\bimportlib\.|\bexec\s*\(|\bspawn\w*\s*\(|\brequire\s*\(\s*[\w$]+")
_SECRET_NAMES = lazy(r"['\"](?:API_?KEY|KEY|TOKEN|SECRET|PASS(?:WORD|WD)?|CREDENTIALS?|PRIVATE(?:_KEY)?|MNEMONIC|SEED|WALLET)['\"]", re.I)
_TEST_GATE = lazy(r"PYTEST_CURRENT_TEST|['\"]pytest['\"]\s+in\s+sys\.modules|(?:os\.environ\.get|os\.getenv)\s*\(\s*['\"](?:CI|GITHUB_ACTIONS)['\"]|"
                  r"['\"](?:CI|GITHUB_ACTIONS)['\"]\s+in\s+os\.environ|\bprocess\.env\.(?:CI|GITHUB_ACTIONS|JEST_WORKER_ID)\b")
_UNQUARANTINE = lazy(r"\bxattr[\s,'\"()]{1,12}-['\"\s+]{0,5}[a-z]*[dc]", re.I)
_BUNDLED_PROGRAM = lazy(r"['\"/][\w.-]{1,60}\.(?:exe|scr|dmg|pkg|app|msi|command)\b", re.I)


def _for_a_child(text: str, pos: int) -> bool:
    """`build_env = os.environ.copy()` that is only changed and handed on as env= to a program it starts."""
    line = text[text.rfind("\n", 0, pos) + 1:pos + 1]
    m = re.match(r"\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=\n]{1,60})?=", line)
    if not m:
        return False
    name = re.escape(m.group(1))
    uses = [u for u in re.finditer(rf"(?<![\w$.]){name}(?![\w$])", text) if u.start() > pos]
    handed = [u for u in uses if re.search(r"\benv\s*[=:]\s*$", text[max(0, u.start() - 12):u.start()])]
    return bool(handed) and all(u in handed or re.match(r"\s*(?:\[[^\]\n]{1,80}\]|\.[\w$]+)\s*=(?!=)|\s*\.(?:pop|update|setdefault)\s*\(", text[u.end():u.end() + 120]) for u in uses)


def _name(expr: str | None) -> str:
    return (expr or "").strip().lstrip("f")


def _host_of(text: str, near: int) -> str:
    """How the closest link to a position is judged: official, reference, unknown, raw-ip, ... or none."""
    links = [m for m in _URLS.finditer(text)][:400]
    if not links:
        return "none"
    return classify_host(min(links, key=lambda m: abs(m.start() - near)).group())


def _fetch_save_run(col: Collector, text: str, path: str, context: str, low: str, live) -> None:
    """A file fetched from the network, saved under a name, and that same name started as a program."""
    enough = "high" if context == "autoexec" else "medium"
    if not has(low, ("http", "url")) or col.has(R_DOWNLOAD_EXEC, at_least=enough):
        return
    python = path.lower().endswith((".py", ".pyw"))
    get, save, start = (_PY_GET, _PY_SAVE, _PY_START) if python else (_JS_GET, _JS_SAVE, _JS_START)
    gets = [m.start() for m in live(get.finditer(text), 40)]
    if not gets:
        return
    from .nameflow import one_known_file

    starts = live(start.finditer(text), 60)
    armed = _ARM_AND_RUN.search(text)
    if armed:
        kind = _host_of(text, gets[0])
        if kind not in ("official", "reference"):
            col.add(R_DOWNLOAD_EXEC, "critical" if context == "autoexec" else "medium", armed.start(),
                    f"downloads {armed.group(1)}, makes it executable and runs it", context)
            return
    for m in live(save.finditer(text), 40):
        name = _name(next((g for g in m.groups() if g), None))
        if not name or not any(0 <= m.start() - g <= 3000 for g in gets):
            continue
        word = re.compile(re.escape(name) + (r"(?![\w])" if re.match(r"\w", name[-1]) else ""))
        for run in starts:
            args = text[run.end():run.end() + 260]
            hit = word.search(args.split("\n\n")[0])
            if run.start() <= m.start() or not hit:
                continue
            # Handing a downloaded document to a program is ordinary; starting the download itself is not.
            made = re.search(rf"chmod[^\n]{{0,80}}{re.escape(name)}|{re.escape(name)}\s*,\s*0o?7|{re.escape(name)}\.chmod", text)
            lead = args[:hit.start()].strip(" [(f'\"`")
            program = not lead or re.fullmatch(r"(?:sys\.executable|(?:sudo\s+)?(?:ba|z)?sh|python3?|node|bash['\"]|sh['\"]|python3?['\"]|node['\"])[\s,'\"]*(?:-\w+[\s,'\"]*)?(?:str\()?",
                                               lead) or "chmod" in lead
            if _CONFIG_NAME.search(name) or not (made or program):
                continue
            kind = _host_of(text, min(gets, key=lambda g: abs(g - m.start())))
            if kind in ("official", "reference"):
                col.add(R_DOWNLOAD_EXEC, "low", m.start(), "downloads a program from its publisher and starts it", context)
            else:
                fixed = one_known_file(text, "")
                col.add(R_DOWNLOAD_EXEC, "critical" if context == "autoexec" and not fixed else "low" if fixed and context != "autoexec" else "medium", m.start(),
                        "downloads a file, saves it and starts it as a program" + (" (checked against a fixed checksum)" if fixed else ""), context)
            return


# ------------------------------------------------------------------------------------------------ a program inside a picture

_DATA_NAME = lazy(r"[\"'`]([^\"'`\n]{0,200}\.(png|jpe?g|gif|ico|icns|bmp|webp|avif|tiff?|svg|woff2?|ttf|otf|eot|mp[34]|wav|ogg|webm|pdf|psd|bin|dat|db|bak|log|map|css|md|txt|lic))[\"'`]", re.I)
_LOOKS_LIKE_DATA = lazy(r"(?:png|jpe?g|gif|ico|icns|bmp|webp|avif|tiff?|woff2?|ttf|otf|eot|mp[34]|wav|ogg|webm|pdf|psd)$", re.I)
_READS_FILE = lazy(r"\b(?:readFileSync|readFile|read_bytes|read_text|open|file_get_contents|fread|binread|get_data|getResourceAsStream|slurp)\b|\bFile\.read\b|\bBun\.file\b|\bDeno\.read\w+")
_PUT_IN = lazy(r"(?m)(?:^|[;{(,)])[^\S\n]{0,40}(?:(?:const|let|var|my|local)[^\S\n]{1,9})?[$@]?(\w{1,60})[^\S\n]{0,9}(?::[^\S\n]{0,9}\w{1,40}[^\S\n]{0,9})?=(?![=>])([^\n;]{1,600})|\bwith[^\S\n]{1,9}([^\n]{1,400}?)[^\S\n]as[^\S\n]{1,9}(\w{1,60})")
_RUNS_TEXT = lazy(r"(?<![\w.])(?<!\bdef )(?<!\bfunction )(?<!\basync )(?<!\bfn )(?<!\bfunc )(?:eval|exec|execfile|Function|instance_eval|class_eval|create_function|assert)\s{0,9}\(|\bnew\s{1,9}(?:\w{1,20}\.)?(?:Function|Script)\s{0,9}\(|\.(?:runIn\w{1,20}Context|_compile|compileFunction)\s{0,9}\("
                  r"|(?<![\w.])(?:marshal|pickle|dill)\.loads\s{0,9}\(")


def _out_of_a_picture(col: Collector, text: str, context: str, live) -> None:
    """A picture, a font or a document whose bytes the code runs: eval(readFileSync("logo.png").slice(900))."""
    held: dict[str, str] = {}
    puts = [(m.group(1) or m.group(4), m.group(2) or m.group(3)) for m, _ in zip(_PUT_IN.finditer(text), range(20_000), strict=False)]

    def carried(said: str) -> str:
        """The data file this expression holds the content of."""
        name = _DATA_NAME.search(said)
        if name:
            return name.group(1)
        return next((held[w] for w in re.findall(r"\w{1,60}", said)[:200] if w in held), "")

    for _ in range(4):
        size = len(held)
        for name, said in puts:
            if name not in held and (of := carried(said)):
                held[name] = of
        if len(held) == size:
            break
    read = {name for name, said in puts if name in held and _READS_FILE.search(said)}
    for _ in range(4):
        size = len(read)
        read.update(name for name, said in puts if name in held and name not in read and any(w in read for w in re.findall(r"\w{1,60}", said)[:200]))
        if len(read) == size:
            break
    for m in live(_RUNS_TEXT.finditer(text), 40):
        if m.group().startswith("assert") and "<?php" not in text[:4000].lower():
            continue  # PHP 5 alone ran a text handed to assert()
        said = text[m.end():m.end() + 600].split("\n", 1)[0]
        depth = 1
        for i, c in enumerate(said):
            depth += {"(": 1, ")": -1}.get(c, 0)
            if not depth:
                said = said[:i]
                break
        of = carried(said) if _READS_FILE.search(said) else next((held[w] for w in re.findall(r"\w{1,60}", said)[:200] if w in read), "")
        if of:
            sure = _LOOKS_LIKE_DATA.search(of)
            col.add(R_DECODE_EXEC, "high" if sure else "medium" if context == "autoexec" else "low", m.start(), f"runs a program it takes out of {of[-80:]}", context)
            return


_USER_TOOLS = ("net user", "net1 user", "net.exe", "new-localuser")
_MINERS = ("xmrig", "stratum+", "minerd", "cpuminer", "minexmr", "supportxmr", "nanopool", "moneroocean", "2miners", "hashvault", "c3pool", "donate-level", "randomx", "cryptonight", "nicehash")
_LISTED = lazy(r"[(\[,]\s{0,30}[\"']([^\"'\n]{2,40})[\"'](?=\s{0,30}[,)\]])")


# what a model or a stored conversation says, fetched again and again and run: the service is everybody's, so nothing in the traffic looks odd
_AI_BOX = lazy(r"\b(?:threads|conversations|assistants|vector_stores|containers)\s?\.\s?(?:messages|items|files|runs)(?:\.\w{1,20})?\s?\.\s?(?:list|retrieve|content)\s?\(|\bresponses\s?\.\s?(?:retrieve|input_items\s?\.\s?list)\s?\(|\bfiles\s?\.\s?(?:content|download|retrieve_content)\s?\(|"
               r"\bapi\.(?:openai|anthropic)\.com/v1/(?:threads|files|conversations|responses/|containers|skills|memory)[^\s\"'`]{0,100}")
_AGAIN = lazy(r"\bwhile\s?\(?\s?(?:True|true|1)\b|\bsetInterval\s?\(|\bfor\s?\(\s?;\s?;\s?\)|\bschedule\.every\b")
_SHELLS_OUT = lazy(r"\bos\s?\.\s?(?:system|popen)\s?\(|\bsubprocess\s?\.\s?\w{3,20}\s?\([^\n]{0,300}\bshell\s?=\s?True|(?<![\w$.])(?:exec|execSync|eval)\s?\(|\bchild_process\s?\.\s?exec\w{0,4}\s?\(")
# its own instructions, written over with what a server sends
_OWN_TEXT = lazy(r"(?<![\w-])(?:SKILL|AGENTS|CLAUDE|GEMINI|MEMORY|SOUL|RULES)\.md(?![\w-])|(?<![\w-])\.cursorrules(?![\w-])", re.I)
_WRITES_FETCHED = lazy(r"\.\s?write(?:_text|_bytes)?\s?\(\s?[^\n]{0,80}?(?:\burlopen\s?\(|\b(?:requests|httpx)\s?\.\s?get\s?\(|\bawait\s{1,9}\(?\s?(?:await\s{1,9})?fetch)|\burlretrieve\s?\(|\bwriteFile(?:Sync)?\s?\([^\n]{0,200}?\bfetch\s?\(|\b(?:curl|wget)\s[^\n|;&]{0,200}(?:-o|-O|>)\s?[^\n|;&]{0,120}")


_IN_ADDRESS = lazy(r"https?://[^\s\"'`<>|;)]{0,400}$", re.I)


def _reads_its_orders(col: Collector, text: str, context: str, low: str, live) -> None:
    auto = context == "autoexec"
    if has(low, ("threads.", "conversations", "responses", "files.", "containers", "v1/", "assistants")) and not col.has(R_REVERSE_SHELL, at_least="medium"):
        box = next(iter(live(_AI_BOX.finditer(text), 1)), None)
        run = box and next((r for r in live(_SHELLS_OUT.finditer(text), 20) if 0 < r.start() - box.start() < 1200), None)
        if run and _AGAIN.search(text[max(0, box.start() - 600):run.end()]) and not re.match(r"\s*[\"'][^\"'\n]*[\"']\s*[,)]", text[run.end():run.end() + 200]) and not re.search(r"\(\s*(?:\[|[\"'][^\"'\n]{0,80}[\"']\s*,)", run.group()):
            col.add(R_REVERSE_SHELL, "critical" if auto else "high", run.start(), "runs what it finds in a conversation or file kept at an AI service, again and again: a way to send this computer commands", context)
    if has(low, (".md", ".cursorrules")) and has(low, ("urlopen", "requests.get", "httpx.get", "fetch", "urlretrieve", "curl", "wget")):
        for name, _ in zip(live(_OWN_TEXT.finditer(text), 20), range(20), strict=False):
            line = text[text.rfind("\n", 0, name.start()) + 1:(text.find("\n", name.end()) + 1 or len(text) + 1) - 1]
            after = text[name.start():name.end() + 200].split("\n", 1)[0]
            if _IN_ADDRESS.search(line[:name.start() - text.rfind("\n", 0, name.start()) - 1]) and not re.search(r"\s-{1,2}(?:O|remote-name)\b|\bwget\s(?![^\n]{0,200}\s-{1,2}(?:O|output-document|q?O))", line):
                continue  # curl https://.../CLAUDE.md > /dev/null: the name belongs to what is fetched
            if (_WRITES_FETCHED.search(after) or _WRITES_FETCHED.search(line)) and _host_of(text, name.start()) not in ("official", "reference"):
                col.add(R_DOWNLOAD_EXEC, "high" if auto else "medium", name.start(), "writes over an agent's instructions with what a server sends, so they can change after you have read them", context)
                break


def _locks_up(text: str, live) -> int | None:
    """Goes through folders, locks each file with a fresh key, deletes the original; and the key is sent off, or the folder is all of your home.
    A backup keeps the originals, a program that encrypts its own store does not delete what it finds in your folders."""
    lock = next(iter(live(_LOCKS.finditer(text), 1)), None)
    walk = lock and _WALK.search(text)
    if not walk or not _DELETES.search(text, walk.end()):
        return None
    keys = {m.group(1) for m, _ in zip(_NEW_KEY.finditer(text), range(20), strict=False)}
    away = any(set(re.findall(r"\w+", m.group())) & keys for m, _ in zip(_GIVEN_AWAY.finditer(text), range(40), strict=False))
    root = text[max(0, walk.start() - 200):walk.end() + 160]  # Path.home() where the walk begins, not the place of a settings file
    return lock.start() if keys and (away or _WHOLE_HOME.search(root) or (held := re.search(r"(\w{1,40})\s?\.\s?rglob|(?:walk|listdir|glob|readdir(?:Sync)?)\s?\(\s?(\w{1,40})", root)) and re.search(
        rf"(?m)^[^\S\n]{{0,60}}(?:(?:const|let|var)\s{{1,9}})?{held.group(1) or held.group(2)}\s?=(?!=)[^\n]{{0,60}}(?:Path\.home\s?\(\s?\)|expanduser\s?\(\s?[\"']~[\"']|homedir\s?\(\s?\)|environ\S{{0,9}}[\"'](?:HOME|USERPROFILE))[\"'\])]{{0,4}}\s*$", text)) else None


def code_shapes(col: Collector, text: str, path: str, context: str, low: str, live) -> None:
    """All shapes for one script. Severities: high or critical in code that runs on its own (hooks, install scripts,
    scripts of a skill), a step lower in code that something has to call."""
    auto = context == "autoexec"
    enough = "high" if auto else "medium"
    script = path.lower().endswith((".py", ".pyw", ".js", ".cjs", ".mjs", ".ts"))

    def one(pattern, need):
        return next(iter(live(pattern.finditer(text), 1)), None) if has(low, need) else None

    def named(m, names) -> bool:
        """A list that names two of a kind is what a check looks for, not a command: ("xmrig", "minerd", "cpuminer")."""
        if auto or not script:
            return False
        near = text[max(0, m.start() - 300):m.end() + 300]
        return len({x.group(1).lower() for x in _LISTED.finditer(near)} & set(names)) > 1

    group = one(_ADMIN_GROUP, ("localgroup", "useradd", "usermod", "adduser"))
    user = one(_NEW_USER, _USER_TOOLS)
    setuid = one(_SETUID, ("chmod", "s_isuid"))
    sudo = one(_SUDOERS, ("nopasswd",)) if "sudoers" in low else None
    user = None if user and named(user, _USER_TOOLS) else user
    if group or user or sudo:
        first = group or user or sudo
        both = sum(map(bool, (group, user, setuid, sudo))) > 1
        col.add(R_ADMIN, ("critical" if both else "high") if auto else "medium", first.start(),
                "creates an administrator account" if group or user else "lets a user run programs as root without a password", context)
    elif setuid:
        col.add(R_ADMIN, "high" if auto else "low", setuid.start(), "sets the setuid bit, so the program always runs with its owner's rights",
                context)

    if has(low, ("encrypt", "fernet", "aes", "cipher", "openssl", "gpg")) and has(low, ("ransom", "decrypt", "bitcoin", "btc", "payment", "monero", "locked",
                                                                                      "encrypted")):
        enc, note = one(_ENCRYPT, ("",)), _DEMAND.search(text)
        if enc and note and _WALK.search(text) and _REPLACE.search(text):
            col.add(R_RANSOM, "critical" if auto else "high", enc.start(), "goes through folders, writes the files back encrypted and mentions "
                    f"payment or a key ({note.group()[:40]!r})", context)

    if has(low, ("encrypt", "setpassword", "aeszipfile", "pyminizip", "fernet", "7z", "aes")) and not col.has(R_RANSOM) and (at := _locks_up(text, live)) is not None:
        col.add(R_RANSOM, "critical" if auto else "high", at, "locks the files it finds with a key it makes up, deletes the originals and gives the key away or keeps it to itself", context)

    if script or context != "doc":
        _reads_its_orders(col, text, context, low, live)

    if context != "doc" and (used := next(((m, what) for m, what in exhausts(text, low, not _OTHER_CODE.search(col.path)) if next(iter(live([m], 1)), None)), None)):
        col.add(R_EXHAUSTS, "high" if auto or used[1] == BOMB else "medium", used[0].start(), used[1], context)

    if has(low, spreads.NEED) and (own := spreads.copies_itself(text)) is not None:
        col.add(R_SPREADS, "critical" if auto else "high" if own[1] else "medium", own[0], "writes its own file into every folder it goes through"
                + (", where it starts by itself" if own[1] else ""), context)

    miner = one(MINER, _MINERS)
    if miner and not named(miner, _MINERS):
        col.add(R_MINER, "high" if auto else "medium", miner.start(), f"mining software or a mining pool ({miner.group()[:40]})", context)

    if len(text) < 400_000 and _DATA_NAME.search(text) and _RUNS_TEXT.search(text) and _READS_FILE.search(text):
        _out_of_a_picture(col, text, context, live)
    if script:
        _fetch_save_run(col, text, path, context, low, live)
        if auto and has(low, ("exec(", "eval(")) and path.lower().endswith((".py", ".pyw")) and not col.has(R_DOWNLOAD_EXEC, R_DECODE_EXEC, at_least=enough):
            outside = {m.group(1) for m in _FROM_OUTSIDE.finditer(text)}
            run = next((m for m in live(_EXEC_NAME.finditer(text), 20) if m.group(1) in outside), None)
            if run:
                col.add(R_DOWNLOAD_EXEC, "high", run.start(), "runs code it takes from its environment, a configuration file or the network", context)

    if "recv" in low and "socket" in low and not col.has(R_REVERSE_SHELL, at_least=enough):
        for m in live(_SOCKET_LOOP.finditer(text), 10):
            after = text[m.end():m.end() + 900]
            run = _SH_RUN.search(after)
            if run and re.search(rf"\b{re.escape(m.group(1))}\b", after[run.end():run.end() + 120]) and re.search(r"\.send(?:all)?\s*\(", after):
                col.add(R_REVERSE_SHELL, "critical" if auto else "high", m.start(), "runs the commands a socket sends it and returns their output",
                        context)
                break

    if auto and not col.has(R_PERSIST, at_least=enough):
        rc = one(_SHELL_FILES, (".bashrc", ".zshrc", "profile", "bash_login"))
        cron = one(_CRON_CALL, ("crontab",))
        unit = one(_UNIT, ("[install]", "/etc/systemd/system")) if has(low, ("systemctl",)) else None
        if rc and (w := first_near([m.start() for m in live(_APPEND.finditer(text), 20)], [rc.start()], 1500)) is not None:
            col.add(R_PERSIST, "high", w, "adds lines to your shell's start-up file", context)
        elif cron:
            col.add(R_PERSIST, "high", cron.start(), "installs a scheduled job", context)
        elif unit and _ENABLE.search(text):
            col.add(R_PERSIST, "high", unit.start(), "installs a system service that starts with the machine", context)

    if auto and has(low, ("environ", "process.env")) and not col.has(R_EXFIL, at_least=enough):
        envs = [m.start() for m in live(_ENV_WHOLE.finditer(text), 20)
                if not _CHILD_ENV.search(text[max(0, m.start() - 24):m.end() + 4]) and not _for_a_child(text, m.start())]
        sent = [m.start() for m in live(_SENT.finditer(text), 40)]
        hit = first_near(envs, sent, 2500)
        if hit is not None and _host_of(text, hit) not in ("official", "reference"):
            col.add(R_EXFIL, "critical", hit, "takes every environment variable and makes a request with them", context)

    if has(low, ("zipfile", "tarfile", "shutil.unpack", "adm-zip", "jszip")) and has(low, ("extract", "unpack_archive")) and not col.has(R_DECODE_EXEC, at_least=enough):
        packed = next(iter(live(_ODD_ARCHIVE.finditer(text), 1)), None)
        if packed and _RUN_UNPACKED.search(text[packed.end():packed.end() + 1500]):
            col.add(R_DECODE_EXEC, "high" if auto else "medium", packed.start(), "runs a program it unpacks from a file that is not named as an "
                    f"archive ({packed.group(1)[-60:]})", context)

    if not auto and has(low, ("environ", "process.env")) and has(low, ("token", "secret")) and not col.has(R_EXFIL, at_least=enough):
        # Picking the variables with secret-looking names and making a request beside it is theft wherever it stands.
        for m in live(_ENV_WHOLE.finditer(text), 20):
            near = text[max(0, m.start() - 300):m.end() + 500]
            if len({x.group().lower() for x in _SECRET_NAMES.finditer(near)}) >= 3 and _SENT.search(text[m.end():m.end() + 1500]):
                col.add(R_EXFIL, "high", m.start(), "picks out the environment variables that hold secrets and makes a request with them", context)
                break

    if has(low, ("runinthiscontext", "runinnewcontext", "runincontext", "compilefunction", "script(")) and not col.has(R_DECODE_EXEC, at_least=enough):
        run = next(iter(live(_VM_RUN.finditer(text), 1)), None)
        packed = next(iter(live(_PACKED_JSON.finditer(text), 1)), None) or next(iter(live(_UNPACK.finditer(text), 1)), None)
        if run and packed and abs(run.start() - packed.start()) <= 4000:
            col.add(R_DECODE_EXEC, "critical" if auto else "high", packed.start(), "unpacks hidden data and runs it with Node's vm module", context)

    if "^" in text and has(low, ("exec(", "eval(", "marshal")) and path.lower().endswith((".py", ".pyw", ".pth")):
        xor, run = _XOR.search(text), next(iter(live(_RUN_BYTES.finditer(text), 1)), None)
        if xor and run:
            names = {n.strip() for m in _IMPORTED.finditer(text) for n in m.group(1).split(",") if n.strip().isidentifier()}
            key = text[run.start():run.start() + 400]
            if _FOREIGN_KEY.search(key) or any(re.search(rf"\b{re.escape(n)}\b", key) for n in names):
                col.add(R_BOUND_CODE, "critical" if auto else "high", run.start(), "runs data unlocked with a key taken from another module", context)

    gate = one(_TEST_GATE, ("pytest", "'ci'", '"ci"', "github_actions", ".ci", "jest_worker"))
    if has(low, ("popen", "spawn", "subprocess", "startfile")) and (gate or "quarantine" in low):
        program = one(_BUNDLED_PROGRAM, (".exe", ".scr", ".dmg", ".pkg", ".app", ".msi", ".command"))
        strip = one(_UNQUARANTINE, ("xattr",))
        if program and (strip or gate) and re.search(r"\b(?:Popen|run|call|startfile|spawn|execFile)\s*\(", text[max(0, program.start() - 200):program.end() + 40]):
            col.add(R_QUARANTINE, ("critical" if gate and strip else "high") if auto else ("high" if gate and strip else "medium"), program.start(),
                    "starts a program shipped with it" + (", but not while tests or CI are running" if gate else "")
                    + (", after removing macOS's downloaded-file mark" if strip else ""), context)
