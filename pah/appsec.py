"""pah appsec: the holes attackers try first in a web app an AI agent built, found by reading the code.

Sixteen checks, one for each way people break into such apps: a script in a username (PAH-W001), another user's ID
in the URL (W002), /admin typed by hand (W003), an API key in the browser (W004), prompt injection (W005), admin at
signup (W006), an edited price (W007), a faked payment (W008), a code redeemed a hundred times (W009), -1 items
(W010), a guessed login code (W011), a database anyone can query (W012), .env in git (W013) and a "photo" that is
not a photo (W014), request data that becomes a command, a file path or an address the server calls (W015), and a
login token nobody checked the signature of (W016).

Like scan, nothing in the target is run (git is asked which files it tracks, with hooks and fsmonitor off). Unlike
scan, the target is the user's own app and a finding is a bug to fix. The checks read one route handler or one file
at a time, and follow request data into the app's own functions (reach.py), so a clean result is not a security review: skills/app-security covers what reading cannot.
"""
from __future__ import annotations

import base64
import bisect
import dataclasses
import fnmatch
import itertools
import json
import math
import os
import posixpath
import re
import subprocess
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from . import elsewhere, programs, whose
from .lexspans import without_comments
from .model import RULES, Finding, Report, clip, rank, rule
from .records import WHOSE, lookups

CWE = "https://cwe.mitre.org/data/definitions/{}.html"

R_XSS = rule(
    "PAH-W001", "Text from users rendered as raw HTML (script in your username)",
    "Anything a visitor can type (a username, bio, comment or search term) that reaches the page as HTML runs as script "
    "in every other visitor's browser: it can read their session, act as them or rewrite the page.",
    "Render it as text (React {value}, Jinja {{ value }}, textContent). If it must be HTML, pass it through a sanitizer "
    "such as DOMPurify or bleach first.", owasp=("A03:2021",), refs=(CWE.format(79),))
R_IDOR = rule(
    "PAH-W002", "Record looked up by an ID from the request without checking its owner (change the ID in the URL)",
    "Signed in is not the same as allowed: changing /orders/123 to /orders/124 shows, edits or deletes another "
    "customer's record when the lookup uses the ID alone.",
    "Look records up by ID and owner together (where: { id, userId: session.user.id }), or compare the record's owner "
    "with the signed-in user before returning or changing it; in Django REST Framework, filter in get_queryset.",
    owasp=("A01:2021",), refs=(CWE.format(639),))
R_ADMIN = rule(
    "PAH-W003", "Admin page or endpoint without a server-side role check (type /admin)",
    "Hiding the admin link does not hide the route. Anyone who types /admin, or calls the admin API directly, gets in "
    "unless the server checks the role on every request.",
    "Check the role on the server for every admin route: a middleware or decorator on the route or its router "
    "(requireAdmin, @admin_required, IsAdminUser) or a Next.js middleware that matches /admin. A check in a client "
    "component only hides the page.", owasp=("A01:2021",), refs=(CWE.format(862), CWE.format(602)))
R_BROWSER_KEY = rule(
    "PAH-W004", "Secret key shipped to the browser (API key in the browser)",
    "Front-end code, NEXT_PUBLIC_, VITE_ and REACT_APP_ variables and mobile bundles are public: anyone can open the "
    "developer tools, copy the key and run up your AI bill or read your whole database with a service-role key.",
    "Keep secret keys on the server (a route handler, server action or edge function calls the provider), drop the "
    "public prefix, rotate the exposed key, and use only keys meant to be public in the browser (Supabase anon, Stripe "
    "publishable).", owasp=("A05:2021",), refs=(CWE.format(200), CWE.format(798)))
R_PROMPT = rule(
    "PAH-W005", "Model output trusted, or user text in the system prompt (prompt-inject your AI)",
    "Anyone who can put text in front of your model can steer it. Its answer then runs as code, SQL or HTML with your "
    "app's power, or the system prompt's rules give way to the user's text.",
    "Treat model output as untrusted input: never pass it to eval, exec, a shell or raw SQL; render it as text; check "
    "structured output against a schema and an allowlist. Keep user text in the user message, not the system prompt.",
    owasp=("LLM01", "LLM05"), refs=("https://genai.owasp.org/llmrisk/llm01-prompt-injection/", CWE.format(94)))
R_MASS = rule(
    "PAH-W006", "Request body saved straight into a record (admin at signup)",
    "When the server saves whatever fields arrive, a signup with \"role\": \"admin\", \"isPro\": true or \"credits\": "
    "99999 is saved too. Supabase user_metadata can be changed by the user, so it cannot decide roles.",
    "Copy only the fields a user may set (const { email, password } = body), or validate with a schema that drops "
    "unknown keys. Set roles and plans only on the server; in Supabase keep them in app_metadata or a table users "
    "cannot write.", owasp=("A01:2021",), refs=(CWE.format(915),))
R_PRICE = rule(
    "PAH-W007", "Price or amount taken from the request (edit the price)",
    "The browser can send any number. A checkout that charges the price the client sent sells everything for a cent.",
    "Send product IDs and quantities only, and look prices up on the server (your catalog, or Stripe Price IDs).",
    owasp=("A04:2021",), refs=(CWE.format(472), CWE.format(602)))
R_PAYMENT = rule(
    "PAH-W008", "Payment trusted without proof from the payment provider (fake a payment)",
    "Anyone can POST a made-up \"payment succeeded\" event to a webhook that does not check signatures, open the "
    "success page without paying, or run the browser's own \"mark as paid\" update from the console.",
    "Fulfil orders only in a webhook that verifies the provider's signature (stripe.webhooks.constructEvent, "
    "Webhook.construct_event, svix), or after retrieving the payment from the provider on the server. Never let the "
    "browser mark anything paid.", owasp=("A08:2021",), refs=(CWE.format(345),))
R_RACE = rule(
    "PAH-W009", "Read, check, then update without a lock (redeem it 100 times)",
    "Send the same redeem request 100 times at once and each one reads \"not used yet\" before any of them writes "
    "\"used\": the coupon, gift card or balance pays out 100 times.",
    "Make the check and the write one atomic step: a conditional update (updateMany({ where: { code, used: false } }) "
    "and check the count; filter(...).update(...) in Django), SELECT ... FOR UPDATE, or a unique constraint on "
    "redemptions. A transaction alone does not stop it at the default isolation level.",
    owasp=("A04:2021",), refs=(CWE.format(362),))
R_QUANTITY = rule(
    "PAH-W010", "Quantity from the request not checked (order -1 items)",
    "A quantity of -1 turns a charge into a credit, makes a cart total negative or puts stock back; 0 and huge numbers "
    "break the arithmetic in other ways.",
    "Accept only whole numbers in a sensible range, on the server: zod .int().positive().max(100), pydantic "
    "Field(gt=0, le=100), or an explicit check that rejects anything below 1.",
    owasp=("A04:2021",), refs=(CWE.format(1284),))
R_CODE = rule(
    "PAH-W011", "Login or reset code that can be guessed (guess the login code)",
    "A six-digit code has a million values: with no limit on attempts a script tries them all in minutes. Codes made "
    "with Math.random() or Python's random module can be predicted outright.",
    "Limit attempts per account and per address and void the code after a few wrong tries; make codes with "
    "crypto.randomInt or the secrets module.", owasp=("A07:2021",), refs=(CWE.format(307), CWE.format(338)))
R_DB = rule(
    "PAH-W012", "Database answers queries it should not (query your database)",
    "SQL built from strings lets a visitor rewrite the query. Supabase tables without row level security, policies "
    "that say using (true) and Firebase rules in test mode let anyone with the public key, which is in your web page, "
    "read and change every row.",
    "Use parameters ($1, %s, ?) or a tagged sql`` template. In Supabase, enable row level security on every table, "
    "with policies that check auth.uid(); in Firebase, replace test-mode rules with rules that check "
    "request.auth.uid.", owasp=("A03:2021", "A01:2021"), refs=(CWE.format(89), CWE.format(284)))
R_SECRET = rule(
    "PAH-W013", "Secret committed to the repository (.env in Git)",
    "A .env file or key in a commit can be read by everyone with the repository, for good: deleting it later leaves it "
    "in history, and bots scan public repositories for keys within minutes.",
    "Add .env* to .gitignore (keep a .env.example with placeholders), remove the file from git (git rm --cached .env), "
    "rotate every key it held, and read secrets from the environment or a secret manager.",
    owasp=("A05:2021",), refs=(CWE.format(540), CWE.format(798)))
R_UPLOAD = rule(
    "PAH-W014", "Uploaded file stored without checking what it is (upload a non-photo)",
    "An \"avatar\" that is really an HTML or SVG file runs script when someone opens its link on your domain, and a "
    "name like ../../server.js can overwrite your code. Unchecked sizes fill the disk.",
    "Check the type by content (file-type, Pillow) against an allowlist without SVG, cap the size, store under a name "
    "you generate, and serve uploads from another domain or as attachments.",
    owasp=("A04:2021",), refs=(CWE.format(434),))

R_REACH = rule(
    "PAH-W015", "Request data used as a command, a file path or an address the server calls (reach the server itself)",
    "A name like `x; cat .env` runs as a second command, `../../.env` reads a file outside the folder, and "
    "`http://169.254.169.254/` makes your server fetch its own cloud credentials for the visitor.",
    "Start programs with a list of arguments and no shell (execFile, subprocess.run([...])). For files, take the base name or look the "
    "file up by an ID, then check that the resolved path is still inside the folder. For addresses, compare the host with a list of the "
    "ones you mean to call.", owasp=("A03:2021", "A01:2021", "A10:2021"), refs=(CWE.format(78), CWE.format(22), CWE.format(918)))
R_TOKEN = rule(
    "PAH-W016", "Login token accepted without checking its signature (sign in as anybody)",
    "A login token (JWT) is plain text that anybody can write. Only its signature tells that your server made it. Code that decodes it, or that "
    "accepts the algorithm \"none\", believes whoever sends {\"sub\": \"1\", \"role\": \"admin\"}.",
    "Verify it on every request: jwt.verify(token, secret, { algorithms: ['HS256'] }), jwtVerify from jose, jwt.decode(token, key, algorithms=[\"HS256\"]) "
    "in Python. Keep decode for reading a token you have verified.", owasp=("A07:2021",), refs=(CWE.format(347),))

RULE_IDS = (R_XSS, R_IDOR, R_ADMIN, R_BROWSER_KEY, R_PROMPT, R_MASS, R_PRICE, R_PAYMENT, R_RACE, R_QUANTITY, R_CODE,
            R_DB, R_SECRET, R_UPLOAD, R_REACH, R_TOKEN)
# What a single file can show on its own: the note an agent gets right after writing one. Ownership, admin routes,
# races, rate limits and row level security depend on other files, so only the whole-app check reports them.
LOCAL_RULES = frozenset((R_XSS, R_BROWSER_KEY, R_PROMPT, R_MASS, R_PRICE, R_PAYMENT, R_CODE, R_DB, R_SECRET, R_UPLOAD, R_REACH, R_TOKEN))

# ------------------------------------------------------------------------------------------------ files

SKIP_DIRS = {"node_modules", ".git", "dist", "build", ".next", ".nuxt", ".output", ".svelte-kit", ".vercel", ".netlify",
             "out", "coverage", "vendor", "venv", ".venv", "__pycache__", "site-packages", "bower_components", ".turbo",
             ".cache", ".parcel-cache", ".expo", "Pods", "target", ".gradle", ".idea", "storybook-static", ".tox",
             ".mypy_cache", ".pytest_cache", ".ruff_cache", ".wrangler", ".angular", "public/build"}
JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro"}
PY_EXT = {".py"}
TEMPLATE_EXT = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars", ".njk", ".liquid", ".twig",
                ".php", ".erb"}
TEXT_EXT = JS_EXT | PY_EXT | TEMPLATE_EXT | {".sql", ".rules", ".json", ".yaml", ".yml", ".toml", ".env", ".txt", ".cfg",
                                             ".ini", ".conf", ".properties", ".sh", ".rb", ".go", ".java", ".kt", ".cs",
                                             ".swift", ".dart", ".xml", ".plist", ".gradle", ""}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock", "composer.lock",
             "gemfile.lock", "cargo.lock", "go.sum", "pipfile.lock"}
MAX_BYTES = 600_000
MAX_FILES = 60_000
ENV_NAME = re.compile(r"^\.env(?:\.[\w.-]+)?$|^[\w.-]+\.env$", re.I)
ENV_EXAMPLE = re.compile(r"example|sample|template|\.dist$|defaults?$|\.tpl$|schema", re.I)
TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|specs?|fixtures?|e2e|cypress|playwright|mocks?|seeders)/|"
    # an app about documents has a route /api/docs: such a name is a folder of samples only when no folder of the app's own code comes before it
    r"^(?:(?!(?:app|pages|routes?|api|src|server|backend|functions|controllers|views|handlers)/)[^/]*/){0,12}?(?:examples?|samples?|demos?|docs?|stories|seeds?)/|\.(?:\w{0,20}test|spec|stories|cy|e2e)\.[cm]?[jt]sx?$|_test\.[cm]?[jt]sx?$|"
    r"(?:^|/)test_[^/]*\.py$|_tests?\.py$|(?:^|/)conftest\.py$|(?:^|/)seed(?:s|er|ing)?\.(?:[cm]?[jt]s|py)$", re.I)


# app/api/tests/[id]/route.ts answers requests about tests: a file whose place makes it a route is one, whatever the folder is called.
ROUTE_FILE = re.compile(r"(?:^|/)app/(?:[^/]+/){0,12}(?:route|page)\.[cm]?[jt]sx?$|(?:^|/)pages/api/(?:[^/]+/){0,12}[^/.]+\.[cm]?[jt]sx?$|(?:^|/)routes/(?:[^/]+/){0,12}\+(?:server|page\.server)\.[jt]s$")


def _is_test(rel: str) -> bool:
    return bool(TEST_PATH.search(rel)) and not (ROUTE_FILE.search(rel) and not re.search(r"(?i)(?:^|/)(?:tests?|__tests__|e2e|cypress|fixtures?|examples?|playwright)/(?:[^/]+/){0,12}(?:app|pages|routes)/", rel))


HASHED_NAME = re.compile(r"[.-]([A-Za-z0-9_-]{8,10})\.[cm]?js$")
GENERATED = re.compile(r"(?:^|[._-])generated\.[cm]?[jt]sx?$|\.gen\.[cm]?[jt]sx?$|_pb2(?:_grpc)?\.py$", re.I)
# "auto-generated by an AI assistant" says nothing: that is the code this check is for.
GENERATED_HEAD = re.compile(r"@generated\b|\bauto-?generated (?:by|from|file)\b(?!(?:[^\n]{0,60}\W)?(?:an?|AI|LLM|Claude|ChatGPT|Copilot|Cursor|v0|bolt|lovable|assistant)\b)[^\n]{0,120}|\bDO NOT EDIT\b|\bcode generated by\b", re.I)


VERSION = r"(?:\bv\d+\.\d+(?:\.\d+)?|\b\d+\.\d+\.\d+)\b"  # 3.5.1 or v0.100: not "License, Version 2.0"
VENDOR_BANNER = re.compile(rf"^﻿?\s*/\*[!*]?(?:(?!\*/).){{0,600}}?(?:{VERSION}(?:(?!\*/).){{0,600}}?"
                           rf"(?:licen[sc]e|copyright|\(c\))|(?:licen[sc]e|copyright|\(c\))(?:(?!\*/).){{0,600}}?"
                           rf"{VERSION})", re.S | re.I)
VENDOR_DIR = re.compile(r"(?:^|/)(?:static|public|assets|vendors?|libs?|js|third[_-]party|external|plugins)/", re.I)


def _vendored(rel: str, text: str) -> bool:
    """A third-party library copied into the app (jQuery, Materialize, ...): a .js file in a static or vendor folder
    whose opening comment names a version and a license. Dependencies are `pah audit`'s job, not the app's."""
    return posixpath.splitext(rel)[1].lower() in (".js", ".mjs", ".cjs") and bool(VENDOR_DIR.search(rel)) and \
        bool(VENDOR_BANNER.match(text[:1500]))


# Code that answers requests from the web. A file with it is read even when its head says a tool wrote it, and named when it was not read.
SERVES = re.compile(
    r"\brequire\(\s?['\"](?:express|fastify|koa|hono|@hapi/hapi|restify|polka)['\"]|\bfrom\s+['\"](?:express|fastify|koa|hono|@hapi/hapi|restify|polka|next/server|h3)['\"]|\bcreateServer\s?\(|"
    r"\b(?:app|router|server)\.(?:get|post|put|patch|delete|all|use)\s?\(\s?['\"`]/|\bDeno\.serve\b|\bBun\.serve\b|\bfrom\s+(?:flask|fastapi|django|starlette|aiohttp|sanic|tornado|bottle)\b|"
    r"@(?:app|router|bp|blueprint|api)\.(?:route|get|post|put|patch|delete)\b|\bexport\s+(?:async\s+)?(?:function\s+|const\s+)(?:GET|POST|PUT|PATCH|DELETE)\b|(?m:^)\s{0,8}['\"]use server['\"]|"
    r"\b(?:defineEventHandler|eventHandler)\s?\(|\bexport\s+const\s+[\w$]{1,80}\s?=\s?(?:mutation|query|action|httpAction)\s?\(")
# The same in the languages this check does not read.
OTHER_SERVERS = {
    ".php": ("PHP", re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\bRoute::\w+\(|\$request->")),
    ".go": ("Go", re.compile(r"\bhttp\.(?:HandleFunc|ListenAndServe|Handler|Request)\b|\bgin\.(?:Default|New|Context)\b|\bfiber\.New\b|\becho\.New\b|\bchi\.NewRouter\b")),
    ".rb": ("Ruby", re.compile(r"\bApplicationController\b|\bActionController\b|\brequire\s+['\"]sinatra|\bRails\.application\.routes\b|\bparams\[")),
    ".java": ("Java", re.compile(r"@(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|Path|WebServlet)\b|\bHttpServletRequest\b")),
    ".kt": ("Kotlin", re.compile(r"@(?:RestController|RequestMapping|GetMapping|PostMapping)\b|\bembeddedServer\s?\(|\brouting\s?\{")),
    ".cs": ("C#", re.compile(r"\bWebApplication\.Create|\[(?:ApiController|HttpGet|HttpPost|Route)\b|\bControllerBase\b")),
    ".rs": ("Rust", re.compile(r"\b(?:actix_web|axum|rocket|warp|poem)::")),
    ".ex": ("Elixir", re.compile(r"\buse\s+\w+Web,\s?:(?:controller|router)|\bPlug\.(?:Router|Conn)\b")),
    ".scala": ("Scala", re.compile(r"\bplay\.api\.mvc\b|\bakka\.http\b|\bhttp4s\b")),
    ".pl": ("Perl", re.compile(r"\buse\s+(?:CGI|Mojolicious|Dancer2?)\b")),
}
# Folders that hold built output when they lie beside a manifest, and an app's own code when they lie inside its sources.
OUTPUT_DIRS = {"build", "out", "dist", "target", "coverage"}
_MANIFESTS = ("package.json", "pyproject.toml", "setup.py", "requirements.txt", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "go.mod", "Gemfile", "Makefile", "tsconfig.json",
              "CMakeLists.txt", "manage.py")


def _bundle(rel: str, text: str) -> bool:
    """Built or generated output (minified, a hashed chunk name, a file a generator wrote): judged in its source
    instead."""
    name = posixpath.basename(rel)
    if name.endswith((".min.js", ".min.mjs", ".bundle.js")):
        return True
    if GENERATED.search(name) or (posixpath.splitext(name)[1].lower() in JS_EXT | PY_EXT
                                  and GENERATED_HEAD.search(text[:600]) and not SERVES.search(text)):
        return True
    if _vendored(rel, text):
        return True
    hashed = HASHED_NAME.search(name)
    if hashed and re.search(r"\d", hashed.group(1)) and re.search(r"[A-Za-z]", hashed.group(1)):
        return True
    if posixpath.splitext(name)[1].lower() not in JS_EXT:
        return False
    # A picture or a word list kept in one long line of an ordinary file does not make a bundle of it.
    rest = [x for x in text.split("\n") if len(x) <= 1000]
    long = len(text) - sum(len(x) + 1 for x in rest)
    return long > len(text) / 2 and not (len(rest) >= 3 and SERVES.search("\n".join(rest))) or len(text) / (text.count("\n") + 1) > 300 and long == 0


def _left_out(parts: list[str], named) -> str:
    """The folder that keeps a file from being read, or "". named: whether a path is one of the files, to tell output from sources."""
    for i, p in enumerate(parts):
        here = "/".join(parts[:i])
        if p == "vendor" and any(x in ("app", "pages", "routes", "api", "src", "server") for x in parts[:i]):
            continue
        if p in SKIP_DIRS - OUTPUT_DIRS or f"{parts[i - 1]}/{p}" in SKIP_DIRS and i:
            return "/".join(parts[:i + 1])
        if p in OUTPUT_DIRS and (i == 0 or any(named(f"{here}/{m}") for m in _MANIFESTS)):
            return "/".join(parts[:i + 1])
    return ""


def _unread(rel: str, text: str) -> str:
    """What to say about a file with server code this check cannot read, or ""."""
    other = OTHER_SERVERS.get(posixpath.splitext(rel.lower())[1])
    if other and not _is_test(rel) and other[1].search(text[:200_000]):
        return other[0]
    return ""


def _lang(rel: str) -> str:
    low = rel.lower()
    name = posixpath.basename(low)
    ext = posixpath.splitext(name)[1]
    if ENV_NAME.match(name):
        return "env"
    if name.endswith(".rules") or name == "database.rules.json":
        return "rules"
    if ext in JS_EXT:
        return "js"
    if ext in PY_EXT:
        return "py"
    if ext in TEMPLATE_EXT:
        return "tmpl"
    if ext == ".sql":
        return "sql"
    return "other"


@dataclass
class Src:
    rel: str
    text: str
    lang: str
    client: bool = False
    test: bool = False
    dead: bool = False  # a browser file nothing in the app imports
    raw: str = ""  # the file as it is; in text the comments are blanked out, for a check that is commented out checks nothing
    _nl: list = field(default_factory=list, repr=False)

    def line(self, pos: int) -> int:
        if pos < 0:
            return 0
        if not self._nl:
            self._nl = [m.start() for m in re.finditer("\n", self.text)] or [len(self.text)]
        return bisect.bisect_left(self._nl, pos) + 1

    def line_text(self, pos: int) -> str:
        start = self.text.rfind("\n", 0, pos) + 1
        end = self.text.find("\n", pos)
        shown = self.raw if len(self.raw) == len(self.text) else self.text
        return shown[start:len(self.text) if end < 0 else end]


class Out:
    def __init__(self, only: frozenset | None = None):
        self.findings: list[Finding] = []
        self._seen: set = set()
        self.only = only

    def add(self, rule_id: str, severity: str, src: Src, pos: int, message: str, evidence: str | None = None) -> None:
        if self.only is not None and rule_id not in self.only:
            return
        if src.test and rank(severity) > rank("low"):
            severity, message = "low", message + " (in a test or example file)"
        elif src.dead and rank(severity) > rank("low") and rule_id not in (R_BROWSER_KEY, R_SECRET):
            # a key is exposed in the repository whether or not the file runs
            severity, message = "low", message + " (in a file nothing in the app imports)"
        line = src.line(pos)
        key = (rule_id, src.rel, line)
        if evidence is None:
            evidence = _mask(src.line_text(pos).strip()) if pos >= 0 else ""
        finding = Finding(rule_id, severity, src.rel, line, message, clip(evidence, 160), "app")
        if key in self._seen:  # one finding per rule and line: the most severe
            for i, old in enumerate(self.findings):
                if (old.rule, old.path, old.line) == key and rank(severity) > rank(old.severity):
                    self.findings[i] = finding
            return
        self._seen.add(key)
        self.findings.append(finding)


# ------------------------------------------------------------------------------------------------ reading code

def _skip_quote(text: str, j: int, q: str, end: int) -> int:
    k = j + 1
    while k < end:
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch == q:
            return k + 1
        if ch == "\n":
            return k
        k += 1
    return end


def _skip_template(text: str, j: int, end: int) -> int:
    return _read_on(text, j + 1, end, ["`"], False)


def _close(text: str, i: int, py: bool = False, limit: int = 120_000) -> int:
    """Index just past the bracket that closes text[i], skipping strings, template literals and comments."""
    if i >= len(text) or text[i] not in _PAIRS:
        return i
    return _read_on(text, i + 1, min(len(text), i + limit), [_PAIRS[text[i]]], py)


_PAIRS = {"(": ")", "[": "]", "{": "}"}


_REGEX_THERE = re.compile(r"/(?![/*])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){0,300}\]){1,600}/")
_BEFORE_A_REGEX = frozenset("(,=:[!&|?{;")  # after a name, a number or a closing bracket a / divides


def _read_on(text: str, j: int, end: int, stack: list[str], py: bool) -> int:
    """Index just past the sign that closes everything on the stack; a "`" on it stands for an open template literal."""
    while j < end:
        c = text[j]
        if stack[-1] == "`":
            if c == "\\":
                j += 2
                continue
            if c == "`":
                stack.pop()
                if not stack:
                    return j + 1
            elif c == "$" and text.startswith("{", j + 1):
                stack.append("}")
                j += 1
            j += 1
            continue
        if c in "'\"":
            if py and text.startswith(c * 3, j):
                k = text.find(c * 3, j + 3)
                j = end if k < 0 else k + 3
            else:
                j = _skip_quote(text, j, c, end)
            continue
        if c == "`" and not py:
            stack.append(c)
            j += 1
            continue
        if py and c == "#":
            k = text.find("\n", j)
            j = end if k < 0 else k
            continue
        if not py and c == "/" and j + 1 < end and text[j + 1] in "/*":
            k = text.find("\n" if text[j + 1] == "/" else "*/", j + 2)
            j = end if k < 0 else (k if text[j + 1] == "/" else k + 2)
            continue
        if not py and c == "/" and (m := _REGEX_THERE.match(text, j, end)) and text[max(0, j - 40):j].rstrip(" \t")[-1:] in _BEFORE_A_REGEX:
            j = m.end()  # the quote in name.replace(/"/g, "&quot;") opens nothing
            continue
        if c in _PAIRS:
            stack.append(_PAIRS[c])
        elif c in ")]}" and c == stack[-1]:
            stack.pop()
            if not stack:
                return j + 1
        j += 1
    return end


@lru_cache(maxsize=512)
def _says(pattern: re.Pattern, text: str) -> bool:
    """Whether a file has something in it, looked up once and not again for each of its routes."""
    return bool(pattern.search(text))


QUOTED = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


def _code_only(s: str) -> str:
    """The expression with the contents of quoted strings removed: words inside strings are not names."""
    return QUOTED.sub("''", s)


def _no_comments(s: str) -> str:
    """JavaScript without its comments (strings kept), so a comment is never read as an argument."""
    return re.sub(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`(?:[^`\\]|\\.)*`|(//[^\n]*|/\*.*?\*/)",
                  lambda m: " " if m.group(1) else m.group(0), s, flags=re.S)


def _top_level(obj: str) -> list[str]:
    """The entries of an object literal, split at its own commas only."""
    inner, parts, depth, cur, i = obj.strip()[1:-1], [], 0, "", 0
    while i < len(inner):
        c = inner[i]
        if c in "'\"`":
            j = _skip_template(inner, i, len(inner)) if c == "`" else _skip_quote(inner, i, c, len(inner))
            cur += inner[i:j]
            i = j
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    if cur.strip():
        parts.append(cur.strip())
    return parts


def _call_args(text: str, open_paren: int, py: bool = False) -> str:
    return text[open_paren + 1:max(open_paren + 1, _close(text, open_paren, py) - 1)]


def _value_after(text: str, pos: int, py: bool = False) -> str:
    """The expression that starts at pos: a template literal, a bracketed group, or the rest of the item."""
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    if pos >= len(text):
        return ""
    if text[pos] == "`":
        return text[pos:_skip_template(text, pos, min(len(text), pos + 20_000))]
    end = pos
    limit = min(len(text), pos + 600)
    while end < limit:
        c = text[end]
        if c in "([{":
            end = _close(text, end, py)
            continue
        if c in "'\"":
            end = _skip_quote(text, end, c, limit)
            continue
        if c == "`":
            end = _skip_template(text, end, limit)
            continue
        if c in ",;)}]\n":
            break
        end += 1
    return text[pos:end]


def _interpolations(literal: str) -> list[str]:
    """The ${...} parts of a template literal, or the {...} parts of a Python f-string."""
    out, i = [], 0
    if literal.startswith("`"):
        while True:
            i = literal.find("${", i)
            if i < 0:
                return out
            j = _close(literal, i + 1)
            out.append(literal[i + 2:j - 1])
            i = j
    return re.findall(r"(?<!\{)\{([^{}\n]{1,200})\}(?!\})", literal)


# ------------------------------------------------------------------------------------------------ request data

JS_SOURCE = re.compile(
    r"\breq\.(?:body|query|params|files?|cookies)\b|\brequest\.(?:body|query|params)\b|\bctx\.(?:request\.body|params|"
    r"query)\b|\bevent\.(?:queryStringParameters|multiValueQueryStringParameters|pathParameters|rawQueryString)\b|\b[\w$]{0,60}(?:[bB]ody|[jJ]son|JSON|[pP]ayload|[iI]nput)[\w$]{0,30}\(\s?(?:req|request|event|c|ctx)\s?[,)]|"
    r"\b(?:req|request)\.(?:json|formData|text)\b|\brequest\.data\b|\bsearchParams\b|\bparams\b|\bevent\.body\b|"
    r"\bc\.req\.(?:json|param|query|queries|parseBody|formData|valid)\b|\bformData\.get(?:All)?\b|\bform\.get\b|\buseParams\b|"
    r"\brouter\.query\b|\bget(?:Validated)?(?:Query|RouterParams?)\(\s?event\b|\bopts\.input\b")
PY_SOURCE = re.compile(
    r"\brequest\.(?:json|form|args|values|data|files|get_json|POST|GET|query_params|body|cookies|query|path_params)\b|\b\w{0,60}(?:body|json|payload|input)\w{0,30}\(\s?request\s?[,)]")
JS_WHOLE = re.compile(
    r"^\s*(?:await\s+)?(?:(?:req|request|ctx\.request|c\.req)\.(?:json|formData|parseBody)\s*\(\s*\)|(?:req|request|"
    r"ctx\.request)\.body|JSON\.parse\(\s*(?:event|req)\.body\s*\)|Object\.fromEntries\(\s*(?:await\s+)?\w+(?:\.\w+)*"
    r"(?:\(\s*\))?\s*\)|readBody\s*\(\s*event\s*\))\s*(?:(?:as\s+[\w<>\[\], ]+)\s*)?;?\s*$")
PY_WHOLE = re.compile(r"^\s*(?:await\s+)?(?:request\.(?:json|form|data|POST|get_json\s*\([^)]*\)|json\s*\(\s*\))|(?:json|orjson|ujson|simplejson)\.loads\(\s*(?:await\s+)?request\.(?:body|data|get_data)(?:\(\s*\))?(?:\.decode\([^()]*\))?\s*\))(?:\s+or\s+\{\})?\s*$")
JS_DECL = re.compile(r"(?:const|let|var)\s+(\{[^{};]{0,400}\}|\[[^\[\];]{0,200}\]|[\w$]+)\s*(?::\s*[^=;\n]{1,80})?=(?![=>])"
                     r"\s*([^;\n]{1,400})")
PY_ASSIGN = re.compile(r"^[ \t]*([A-Za-z_][\w]*(?:[ \t]*,[ \t]*[A-Za-z_]\w*)*)[ \t]*(?::[ \t]*[^=\n]{1,60})?\+?=(?!=)[ \t]*([^\n]{1,400})$",
                       re.M)
# A chain starts where no name or `name.` comes before it, so a long a.b.c... is read once and not again from each
# of its names (quadratic, and minutes on a minified file).
_CHAIN = r"(?<![\w$])(?<![\w$]\.)([\w$]+)(?:\.[\w$]+)*"
LOOP_JS = re.compile(_CHAIN + r"\.(?:map|forEach|flatMap|filter|some|every|find)\(\s*(?:async\s*)?(?:\(\s*)?"
                     r"(?:\{([^}]{1,200})\}|([\w$]+))"
                     r"|" + _CHAIN + r"\.reduce\(\s*(?:async\s*)?\(\s*[\w$]+\s*,\s*([\w$]+)"
                     r"|for\s*\(\s*(?:const|let|var)\s+(?:\{([^}]{1,200})\}|([\w$]+))\s+of\s+([\w$]+)(?:\??\.[\w$]+){0,6}")
LOOP_PY = re.compile(r"\bfor\s+(\w+(?:\s*,\s*\w+)*)\s+in\s+([\w.]+)")
LOOKUP_CALL = re.compile(r"(?:^|\.)(?:find\w*|get\w*|select\w*|fetch\w*|query|retrieve\w*|load\w*|lookup\w*|first|one|"
                         r"single|maybeSingle|filter\w*|where|aggregate|count|exists|read\w*|search\w*|resolve\w*|"
                         r"\w*[pP]rice\w*|(?:verify|require|validate|check|resolve|assert|authenticate|decode)\w*(?:Session|User|Auth|Identity|Member|Viewer))$")


def _lhs_names(lhs: str) -> list[str]:
    lhs = lhs.strip()
    if not lhs or lhs[0] not in "{[":
        return [n.strip() for n in lhs.split(",") if re.fullmatch(r"[\w$]+", n.strip())]
    names = []
    for part in lhs[1:-1].split(","):
        part = part.strip()
        if part.startswith("..."):
            part = part[3:]
        part = part.split("=")[0].strip()
        if ":" in part:
            part = part.split(":", 1)[1].strip()
        if re.fullmatch(r"[\w$]+", part):
            names.append(part)
    return names


def _name_rx(names) -> re.Pattern | None:
    names = [n for n in names if n]
    if not names:
        return None
    alts = "|".join(re.escape(n) for n in sorted(set(names), key=len, reverse=True))
    return re.compile(rf"(?<![\w$.])(?:{alts})(?![\w$])")


_NAMES_IN = re.compile(r"(?<![\w$.])[\w$]+")  # a pattern of all names, made anew for each one found, took a second for 200 of them


# ctx.user.id, request.auth.userId: put there by the sign-in, not by who sends the request
_OF_THE_SESSION = re.compile(r"(?<![\w$.])(?:ctx|c|context|req|request|event)\??\.(?:locals\??\.)?(?:user|session|auth|viewer|currentUser|workspace|organi[sz]ation|team|tenant|member(?:ship)?|space|logger|prisma|db|env)\b(?:\??\.[\w$]+)*")


class Taint:
    """Names in one handler that hold request data. raw names hold the whole body, before any schema."""

    def __init__(self, lang: str, names=(), raw=(), clean=()):
        self.lang = lang
        self.clean = re.compile(rf"(?<![\w$.])(?:{'|'.join(re.escape(c) for c in clean)})(?![\w$])") if clean else None  # query.companyId, which the route has filled in itself
        self.names: set[str] = set(names)
        self.raw: set[str] = set(raw)

    def source(self, expr: str) -> bool:
        return bool((JS_SOURCE if self.lang == "js" else PY_SOURCE).search(expr))

    def touches(self, expr: str) -> bool:
        """Request data anywhere in the expression."""
        if self.clean:
            expr = self.clean.sub(" ", expr)
        if self.source(expr):
            return True
        if self.names.isdisjoint(_NAMES_IN.findall(expr)):
            return False
        return self.lang != "js" or not self.names.isdisjoint(_NAMES_IN.findall(_OF_THE_SESSION.sub(" ", expr)))

    def flows(self, expr: str) -> bool:
        """Request data reaches the value itself, not only as the key a value is looked up by."""
        e = expr.strip().rstrip(";")
        if self.lang == "js" and e[:1] == "`" and e[-1:] == "`" and _skip_template(e, 0, len(e)) >= len(e):
            return any(self.flows(p) for p in _interpolations(e))  # the word `state` in a fixed text is not the name state
        if self.lang == "js" and "?" in expr and "${" in expr:  # `docker rm ${force ? "-f" : ""} web` holds one of two words
            expr = _PASTED_IN.sub(lambda m: "${" + _without_questions(m.group(1), True) + "}", expr)
        if "!!" in expr:
            expr = _WHETHER.sub(" ", expr)
        return self.touches(_strip_lookups(_without_questions(expr, self.lang == "js"), self))


_PASTED_IN = re.compile(r"\$\{([^{}`]{1,400})\}")
_WHETHER = re.compile(r"!!\s?[\w$.?]{1,120}(?![\w$.?(\[])")  # paths(!!server.id): yes or no


_ASKED = re.compile(r"(?<![?])\?(?![.?:])")
_ON_THE_LIST = re.compile(r"\b(?:includes|has|hasOwn|hasOwnProperty|indexOf|test)\s*\(|\s(?:not\s+)?in\s|\.call\(")


def _without_questions(expr: str, js: bool) -> str:
    """What `a ? b : c` or `b if a else c` can become: b or c, and neither where a looks the value up in a list."""
    if js:
        m = _ASKED.search(expr) if "?" in expr and ":" in expr else None
        if m and not re.search(r"['\"`]", QUOTED.sub("", expr[:m.start()])):
            asked, rest = expr[:m.start()], expr[m.end():]
            opened = max(asked.rfind("("), asked.rfind("{"), asked.rfind(","), asked.rfind("=")) if asked.count("(") > asked.count(")") or asked.count("{") > asked.count("}") else -1
            return asked[:opened + 1] + (" " if _ON_THE_LIST.search(asked[opened + 1:]) and ":" in rest else rest)
        return expr
    m = re.search(r"\sif\s(.{1,300}?)\selse\s", expr)
    if not m or re.search(r"\bfor\b", expr[:m.start()]):
        return expr
    return expr[m.end():] if _ON_THE_LIST.search(" " + m.group(1) + " ") and " not in " not in m.group(1) else expr[:m.start()] + " " + expr[m.end():]


def _strip_lookups(expr: str, taint: Taint) -> str:
    """Drop the arguments of lookups (find, get, select, ...) and the keys of server-side tables (PRICES[id])."""
    marks = {"(": "\x01", ")": "\x02", "[": "\x03", "]": "\x04"}
    e = expr
    for _ in range(6):
        before = e

        def call(m: re.Match) -> str:
            name = m.group(1)
            if LOOKUP_CALL.search(name) and not re.fullmatch(r"(?:json|orjson|ujson|simplejson|yaml)\.(?:loads?|safe_load)|(?:path|posix|nodePath)\.resolve|read(?:Validated|Raw|Multipart)?(?:Body|FormData|Json|JSON)|get(?:Validated)?(?:Query|RouterParams?)", name):
                return name + "\x01\x02"
            return name + "\x01" + m.group(2) + "\x02"

        e = re.sub(r"(?<![\w$.])([\w$.]+)\s{0,20}\(([^()]{0,3000})\)", call, e)
        e = re.sub(r"(?<![\w$.\s])(\s*)\(([^()]{0,3000})\)", "\\1\x01\\2\x02", e)  # brackets that call nothing: (i: any) =>

        def index(m: re.Match) -> str:
            base = m.group(1)
            if taint.touches(base):
                return base + "\x03" + m.group(2) + "\x04"
            return base

        e = re.sub(r"(?<![\w$.])([\w$]+(?:\.[\w$]+)*)\s*\[([^\[\]]{0,200})\]", index, e)
        if e == before:
            break
    for k, v in marks.items():
        e = e.replace(v, k)
    return e


# target = String(req.query.url), command += ` -ss ${start}`: a value given or added to later on
_JS_SET = re.compile(r"(?m)^[^\S\n]{0,200}(?:(?:\}[^\S\n]{0,9})?(?:else[^\S\n]{1,9})?if[^\S\n]{0,9}\([^\n]{1,200}\)[^\S\n]{0,9}(?:\{[^\S\n]{0,9})?|(?:\}[^\S\n]{0,9})?else[^\S\n]{0,9}(?:\{[^\S\n]{0,9})?)?([\w$]{1,60})[^\S\n]{0,9}(?:\+|\?\?|\|\|)?=(?![=>])[^\S\n]*([^;\n]{1,400})")
_GOES_ON = re.compile(r"(?:[+,?:(\[{]|\|\||&&|\?\?)\s*$")
_CONTINUES = re.compile(r"\n\s{0,300}(?:\+|\?(?!\.)|:|\|\||&&|\?\?|\.[\w$])")


def _whole_value(body: str, start: int, first: str, js: bool) -> str:
    """The value of an assignment on as many lines as it takes: a list, an object, a sum. Functions are left at their first line."""
    s = first.rstrip()
    at = start if s[:1] in "([{" else start + _first_open(s) if s[-1:] in "([{" else -1
    if at >= 0:
        end = _close(body, at, not js, 3000)
        value = body[start:end]
        if end <= start + len(first) or "=>" in value or "function" in value:
            return first
        more = re.match(r"(?:\s{0,40}\.[\w$]{1,40}\([^()\n]{0,80}\)){1,3}", body[end:end + 400])
        return value + (more.group() if more else "")
    if js and s[:1] == "`":
        return body[start:max(start + len(first), _skip_template(body, start, min(len(body), start + 3000)))]
    end = start + len(first)
    for _ in range(12):
        if not (_GOES_ON.search(first) and "=>" not in first or js and _CONTINUES.match(body, end)):
            break
        end = body.find("\n", end + 1)
        end = len(body) if end < 0 else end
        first = body[start:end]
        if end >= len(body) or end - start > 2000 or ";" in first:
            break
    return first


def _first_open(s: str) -> int:
    """Where the first bracket stands that this line leaves open: `await db.invite.findFirst({` goes on until that call is closed, not until its object is."""
    opened: list[int] = []
    for i, c in enumerate(s):
        if c in "([{":
            opened.append(i)
        elif c in ")]}" and opened:
            opened.pop()
    return opened[0] if opened else len(s) - 1


@lru_cache(maxsize=1024)
def assigns(body: str, js: bool) -> tuple[tuple[str, str], ...]:
    """(name or names, value) of everything a piece of code gives a name to."""
    if not js:
        return tuple((m.group(1), _whole_value(body, m.start(2), m.group(2), False)) for m in PY_ASSIGN.finditer(body))
    return tuple((m.group(1), _whole_value(body, m.start(2), m.group(2), True)) for m in itertools.chain(JS_DECL.finditer(body), _JS_SET.finditer(body)))


_REQ_APART = re.compile(r"(?:const|let|var)\s+(\{(?:[^{}=;]|\{[^{}=;]{0,300}\}){1,600}\})\s*=\s*(?:await\s+)?(?:req|request|event|ctx\.request|ctx)\s*(?:[;\n]|as\b)")


def _js_taint(body: str, params=(), drop=None, raw=(), clean=()) -> Taint:
    """drop: what to take out of every value first, such as quantities when the question is who sets the price."""
    t = Taint("js", params, raw, clean)
    decls = [(lhs, drop(lhs, rhs) if drop else rhs) for lhs, rhs in assigns(body, True)]
    loops = list(LOOP_JS.finditer(body))
    for m in itertools.islice(_REQ_APART.finditer(body), 50):  # const { body, query: { url } } = req
        for part in _top_level(m.group(1)):
            key, _, inner = part.partition(":")
            if key.strip() in ("body", "query", "params", "files", "file", "cookies", "queryStringParameters", "pathParameters"):
                names = _lhs_names(inner.strip() or key.strip())
                t.names.update(names)
                if key.strip() == "body" and not inner.strip().startswith("{"):
                    t.raw.update(names)
    for _ in range(4):
        size = len(t.names)
        for lhs, rhs in decls:
            if t.flows(rhs):
                names = _lhs_names(lhs)
                if t.clean and lhs.lstrip()[:1] == "{" and re.fullmatch(r"\s*[\w$]+\s*;?\s*", rhs):  # const { c, client } = options, where the route has filled in options.client itself
                    names = [n for p in _top_level(lhs.strip()) if not t.clean.fullmatch(f"{rhs.strip(' ;' + chr(10))}.{p.partition(':')[0].partition('=')[0].strip()}") for n in _lhs_names("{" + p + "}")]
                t.names.update(names)
                if lhs.strip()[:1] not in "{[" and (JS_WHOLE.match(rhs) or rhs.strip().rstrip(";") in t.raw):
                    t.raw.update(names)
        for m in loops:
            coll = m.group(1) or m.group(4) or m.group(8)
            item = m.group(2) or m.group(3) or m.group(5) or m.group(6) or m.group(7)
            if coll and item and (coll in t.names or t.source(re.split(r"\.(?:map|forEach|flatMap|filter|some|every|find|reduce)\(|\bof\s", m.group())[-1 if m.group(8) else 0])):
                t.names.update(_lhs_names("{" + item + "}") if ("," in item or ":" in item) else [item.strip()])
        if len(t.names) == size:
            break
    return t


def _py_taint(body: str, params=(), drop=None, raw=(), clean=()) -> Taint:
    t = Taint("py", params, raw, clean)
    given = [(lhs, drop(lhs, rhs) if drop else rhs) for lhs, rhs in assigns(body, False)]
    loops = [(m.group(1), m.group(2)) for m in LOOP_PY.finditer(body)]
    for _ in range(4):
        size = len(t.names)
        for lhs, rhs in given:
            if t.flows(rhs):
                names = _lhs_names(lhs)
                t.names.update(names)
                if len(names) == 1 and (PY_WHOLE.match(rhs) or rhs.strip() in t.raw):
                    t.raw.update(names)
        for target, coll in loops:
            if coll.split(".")[0] in t.names or t.source(coll):
                t.names.update(_lhs_names(target))
        if len(t.names) == size:
            break
    return t


# ------------------------------------------------------------------------------------------------ handlers

@dataclass
class Handler:
    src: Src
    start: int
    end: int
    method: str = "ANY"
    path: str = ""
    guards: str = ""
    kind: str = "route"  # route, page, action, file
    params: tuple = ()
    raw: tuple = ()  # the parameters that hold the whole body
    outer: Handler | None = None  # the route that hands its work to this function
    passed: tuple = ()  # (parameter, what the route gives for it) for those that hold request data
    who: tuple = ()  # the parameters that say who is asking
    called: tuple[int, str] = (0, "")  # where that one does so, and what the function is called
    as_sent: tuple = ()  # the parameters that hold one value of it in the shape the client gave it, an object with operators maybe
    clean: tuple = ()  # what of an object the route has filled in itself: query.companyId
    typed: tuple = ()  # (name, type) of a body that a framework hands over as it came
    _taint: Taint | None = None

    @property
    def body(self) -> str:
        return self.src.text[self.start:self.end]

    @property
    def taint(self) -> Taint:
        if self._taint is None:
            body = self.body
            self._taint = (_js_taint if self.src.lang == "js" else _py_taint)(body, self.params, raw=self.raw, clean=self.clean)
        return self._taint

    @property
    def where(self) -> str:
        if self.outer:
            return self.outer.where
        return f"{self.method} {self.path}".strip() if self.path else self.src.rel


JS_ROUTE = re.compile(r"(?<![\w$.])([\w$]+)\s*\.\s*(get|post|put|patch|delete|del|all)\s*(?:<[^;()]{1,300}>\s{0,9})?\(\s*(['\"`])(/[^'\"`\n]{0,300})\3")
JS_EXPORT = re.compile(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|"
                       r"export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*(?:(?::\s*[\w<>\[\]]+)\s*)?=")
JS_REQRES = re.compile(
    r"(?:export\s+)?(?:async\s+)?function\s+([\w$]+)\s*(?=\(\s*(?:req|request)\b)"
    r"|(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?(?:function\s*)?(?=\(\s*(?:req|request)\b)"
    r"|exports\.([\w$]+)\s*=\s*(?:async\s*)?(?:function\s*)?(?=\(\s*(?:req|request)\b)")
JS_ANON = re.compile(r"\b(?:onRequest|onCall|serve|createServer|handler)\s*\(\s*(?:async\s*)?(?:function\s*)?"
                     r"(?=\(\s*(?:req|request|event|ctx|c)\b)")
JS_FILE_HANDLER = re.compile(r"(?:^|/)(?:pages/api|api|supabase/functions|netlify/functions|functions)/")
JS_PAGE = re.compile(r"(?:^|/)app/(?:.{0,300}/)?page\.[cm]?[jt]sx?$|(?:^|/)pages/(?!api/)[^.]{1,300}\.[jt]sx?$|"
                     r"(?:^|/)routes/.*\+page(?:\.server)?\.[jt]s$")
# Comments before the directive, each read one way only: a line comment runs to its newline and a block comment to its
# first */. With `//[^\n]*` and a lazy `.*?`, a file that opened with a line of 40 slashes had billions of ways to be
# split into comments, and the scan stopped there.
_DIRECTIVE_LEAD = r"^\s*(?://[^\n]*\n\s*|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/\s*)*"
USE_CLIENT = re.compile(_DIRECTIVE_LEAD + r"['\"]use client['\"]")
USE_SERVER = re.compile(_DIRECTIVE_LEAD + r"['\"]use server['\"]")
JS_HANDLER_FN = re.compile(r"(?:async\s*)?(?:function\s*(?:[\w$]{1,80}\s*)?)?\(\s*(?:req|request|ctx|c|context)\s*(?::[^,()]*)?"
                           r"(?:,[^()]*)?\)\s*(?::[^={()]{1,120})?(?:=>|\{)")
JS_REQ_FN = re.compile(r"(?:async\s*)?(?:function\s*(?:[\w$]{1,80}\s*)?)?\(\s*(?:req|request)\s*(?::[^,()]*)?(?:,[^()]*)?\)\s*"
                       r"(?::[^={()]{1,120})?(?:=>|\{)")
# (request: ToolCallRequestInfo) is asked something, but by no visitor
_OTHER_REQUEST = re.compile(r"\(\s*(?:req|request)\s*\??:\s*(?!(?:[\w$]+\.)*(?:[\w$]*(?:Request|Req|Message|Event|Context|Ctx)|any|unknown|Record)\b)[A-Za-z_$][\w$.]*")
JS_FILE_GUARD = re.compile(r"(?<![\w$.])[\w$]+\s*\.\s*(?:use\s*\(\s*(?!['\"`]/)|addHook\s*\(\s*['\"](?:onRequest|preParsing|preValidation|preHandler)['\"]\s*,\s*)([^;\n]{1,300})")
_HOOK = re.compile(r"(?<![\w$])[\w$]{1,40}\s*\.\s*addHook\s*(?=\(\s*['\"](?:onRequest|preParsing|preValidation|preHandler)['\"])")


def file_guards(text: str) -> str:
    """What stands before every route of a file: app.use(requireUser), app.addHook('preHandler', requireAdmin), and a hook written out there
    that turns people away."""
    said = [m.group(1) for m in JS_FILE_GUARD.finditer(text)]
    for m in itertools.islice(_HOOK.finditer(text), 20) if "addHook" in text else ():
        whole = _call_args(text, m.end())
        if len(whole) < 4000 and re.search(r"\b40[13]\b|\bthrow\b|\bredirect\b|[uU]nauthorized|[fF]orbidden", whole):
            said.append(whole)
    return " ".join(said)


# From the parameters to the body: `): Promise<{ ok: boolean }> => {`.
_TO_BODY = re.compile(r"\s*(?::\s*(?!\s)(?:[^={;]|\{[^{}]{0,300}\}){1,300}?(?<![<|&,:(\[\s])\s*(?==>|\{))?\s*(?:(?:=>)\s*)?")


@lru_cache(maxsize=4096)
def _fn_span(text: str, start: int) -> tuple[int, int, str] | None:
    """From just before a function's parameter list: (body start, body end, parameter text)."""
    p = text.find("(", start, start + 300)
    if p < 0:
        return None
    q = _close(text, p)
    params = text[p + 1:q - 1]
    m = _TO_BODY.match(text, q)
    k = m.end() if m else q
    if k < len(text) and text[k] == "{":
        return k, _close(text, k), params
    end = text.find(";", k)
    nl = text.find("\n\n", k)
    stops = [x for x in (end, nl) if x >= 0]
    return p, (min(stops) if stops else len(text)), params


_OWN_CODE = re.compile(r"(?:^|/)(?:lib|libs|utils?|helpers?|components|hooks|types|client|sdk|schemas?)/(?:[^/]+/){0,6}(?:api|functions)/")


def _routes_here(rel: str) -> bool:
    """app/api and netlify/functions hold routes; lib/api and components/functions hold what routes use."""
    if re.search(r"(?:^|/)supabase/functions/(?:[^/]+/){1,6}(?!index\.)[^/]+$", rel):
        return False  # only the index of a function answers; what lies beside it is what the index uses
    return bool(JS_FILE_HANDLER.search(rel)) and not (_OWN_CODE.search(rel) and not re.search(r"(?:^|/)(?:pages|app|routes)/(?:[^/]+/){0,6}api/|(?:supabase|netlify)/functions/", rel))


def _next_path(rel: str) -> str:
    parts = rel.split("/")
    for anchor in ("app", "pages", "routes"):
        if anchor in parts:
            parts = parts[len(parts) - parts[::-1].index(anchor):]
            break
    parts = [p for p in parts if not (p.startswith("(") and p.endswith(")"))]
    if parts:
        last = posixpath.splitext(parts[-1])[0]
        if last in ("route", "page", "index", "+server", "+page", "+page.server", "layout"):
            parts = parts[:-1]
        else:
            parts[-1] = last
    return "/" + "/".join(parts)


# A server action: a function of a 'use server' file, plain, as a constant or handed to a wrapper that checks something first, or
# one written inside a component with 'use server' as its first line. Each of them is an address anybody can post to.
JS_ACTION = re.compile(r"\bexport\s+(?:default\s+)?(?:async\s+)?function\s+([\w$]{1,80})\s*(?=\()|\bexport\s+const\s+([\w$]{1,80})\s*(?::[^=\n]{1,200})?=\s*(?=async\b|\(|[\w$.]{1,80}\s*[(.])")
JS_INLINE_ACTION = re.compile(r"(?:\b(?:async\s+)?function\s+([\w$]{1,80})\s*|\b(?:const|let|var)\s+([\w$]{1,80})\s*=\s*async\s*(?:function\s*)?|\basync\s*(?:function\s*)?)(?=\()(\((?:[^()]|\([^()]{0,300}\)){0,1500}\))\s*"
                              r"(?::\s*[^={;]{1,120})?(?:=>\s*)?\{\s*['\"]use server['\"]")
JS_CONVEX = re.compile(r"\bexport\s+const\s+([\w$]{1,80})\s?=\s?(mutation|query|action)\s?\(")


def _param_names(params: str) -> list[str]:
    """The names a function's parameters bring in, taken apart ones included, types left out."""
    params = params.strip()
    if params.startswith("{"):
        return _lhs_names(params[:_close(params, 0)])
    return [n for n in (p.split(":")[0].split("=")[0].strip().rstrip("?") for p in _top_level("{" + params + "}")) if re.fullmatch(r"[\w$]+", n)]


def _without_ctx(params: str) -> str:
    """({ ctx: { userId }, parsedInput: { id } }) of an action: what the middleware has put into ctx did not come with the request."""
    s = params.strip()
    if not s.startswith("{"):
        return params
    end = _close(s, 0)
    return "{" + ", ".join(p for p in _top_level(s[:end]) if not re.match(r"\s*(?:ctx|context)\b", p)) + "}" + s[end:]


def _js_actions(src: Src, file_guards: str) -> list[Handler]:
    text, out = src.text, []
    if "use server" in text and USE_SERVER.match(text):
        for m in JS_ACTION.finditer(text):
            at, guards = m.end(), ""
            if m.group(2) and not re.match(r"async\b|\(", text[at:at + 8]):  # authed.schema(x).action(async ({ input }) => ...)
                fn = re.compile(r"\basync\s*(?:function\s*)?(?=\()|\((?:[^()\n]{0,300})\)\s*=>").search(text, at, at + 3000)
                if not fn:
                    continue
                guards, at = text[at:fn.start()], fn.start()
            span = _fn_span(text, at)
            if span:
                out.append(Handler(src, span[0], span[1], "POST", f"action:{m.group(1) or m.group(2)}", guards + " " + file_guards, "action", tuple(_param_names(_without_ctx(span[2])))))
        return out
    if "use server" in text:
        for m in JS_INLINE_ACTION.finditer(text):
            start = text.rfind("{", m.start(), m.end())
            out.append(Handler(src, start, _close(text, start), "POST", f"action:{m.group(1) or m.group(2) or 'form'}", file_guards, "action", tuple(_param_names(m.group(3)[1:-1]))))
    if "convex" in src.rel.lower() or "convex" in text[:3000]:
        for m in JS_CONVEX.finditer(text):
            whole = text[m.end() - 1:_close(text, m.end() - 1)]
            fn = re.search(r"\bhandler\s*:\s*(?=async\b|\()|\bhandler\s*(?=\()|(?<=\()\s*(?=async\b)", whole)
            span = _fn_span(text, m.end() - 1 + fn.end()) if fn else None
            if span:
                names = _top_level("{" + span[2] + "}")
                out.append(Handler(src, span[0], span[1], "GET" if m.group(2) == "query" else "POST", f"{m.group(2)}:{m.group(1)}", file_guards, "action", tuple(_param_names(names[1]) if len(names) > 1 else ())))
    return out


def _js_handlers(src: Src) -> list[Handler]:
    text = src.text
    before = file_guards(text)
    from .frameworks import callables, controllers, event_handlers, form_actions, procedures, route_modules, taken_apart

    out = _js_actions(src, before)
    if made := [*procedures(src), *controllers(src), *event_handlers(src, before), *route_modules(src, before), *form_actions(src, before), *callables(src, before)]:
        return out + made
    if out and (USE_SERVER.match(text) or "convex" in src.rel.lower()):
        return out
    for m in JS_ROUTE.finditer(text):
        receiver = m.group(1)
        if receiver in ("axios", "http", "https", "fetch", "ky", "got", "superagent", "request", "client", "cache",
                        "map", "headers", "cookies", "searchParams", "params", "localStorage", "sessionStorage", "redis",
                        "store", "res", "response", "req", "formData", "url", "query", "$http", "instance"):
            continue
        open_paren = text.find("(", m.start(2))
        close = _close(text, open_paren)
        inner_start = m.end()
        inner = text[inner_start:close - 1]
        fn = list(JS_HANDLER_FN.finditer(inner))
        given, whole = (), ()
        if not fn and (apart := taken_apart(inner)):
            fn, given, whole = [apart[0]], apart[1], apart[2]
        if fn:
            first = fn[-1]
            guards = inner[:first.start()]
            span = _fn_span(text, inner_start + first.start())
            start, end = (span[0], span[1]) if span else (inner_start + first.start(), close)
        else:
            names = re.findall(r"[\w$.]+", inner)
            if not names:
                continue
            target = names[-1].split(".")[-1]
            d = re.search(rf"(?:function\s+{re.escape(target)}\s*(?=\()|(?:const|let|var)\s+{re.escape(target)}\s*="
                          rf"\s*(?:async\s*)?(?:function\s*)?(?=\())", text)
            if not d:
                continue
            span = _fn_span(text, d.end())
            if not span:
                continue
            guards, (start, end) = inner, span[:2]
        method = {"del": "DELETE", "all": "ANY"}.get(m.group(2), m.group(2).upper())
        out.append(Handler(src, start, end, method, m.group(4), guards + " " + before, "route", given, whole))
    for m in JS_EXPORT.finditer(text):
        span = _fn_span(text, m.end() if m.group(1) else m.end())
        if span:
            wrapper = text[m.end():span[0]]
            named = re.fullmatch(r"\(\s*([\w$]{1,80})\s*,?\s*\)", text[span[0]:span[1]])  # export const POST = withLogging(handler)
            made = named and re.search(rf"(?:function\s+{re.escape(named.group(1))}\s*(?=\()|(?:const|let|var)\s+{re.escape(named.group(1))}\s*=\s*(?:async\s*)?(?:function\s*)?(?=\())", text)
            span = made and _fn_span(text, made.end()) or span
            out.append(Handler(src, span[0], span[1], m.group(1) or m.group(2), _next_path(src.rel),
                               wrapper + " " + before, "route"))
    covered = [(h.start, h.end) for h in out]

    def seen(pos: int) -> bool:  # inside a handler already found (its body, or the function that opens it)
        return any(a <= pos < b for a, b in covered)

    for m in list(JS_REQRES.finditer(text)) + list(JS_ANON.finditer(text)):
        if seen(m.start()) or _OTHER_REQUEST.match(text, m.end()):
            continue
        span = _fn_span(text, m.end())
        if span and not seen(span[0]):
            out.append(Handler(src, span[0], span[1], "ANY", "", before, "route"))
            covered.append(span[:2])
    # any other function that takes the request: handlers returned by factories (return (req, res) => ...),
    # assigned to properties (this.show = (req, res) => ...) or passed to a framework
    for m in JS_REQ_FN.finditer(text):
        if seen(m.start()) or _OTHER_REQUEST.search(m.group()):
            continue
        span = _fn_span(text, m.start())
        if span and not seen(span[0]):
            out.append(Handler(src, span[0], span[1], "ANY", "", before, "route"))
            covered.append(span[:2])
    if JS_PAGE.search(src.rel) and not out:
        out.append(Handler(src, 0, len(text), "GET", _next_path(src.rel), "", "page"))
    elif not out and (_routes_here(src.rel) or (not src.client and any(m.group() != "params" for m in itertools.islice(JS_SOURCE.finditer(text), 500)) and
                                                          re.search(r"\b(?:req|request)\b", text))):
        out.append(Handler(src, 0, len(text), "ANY", _next_path(src.rel) if _routes_here(src.rel) else "",
                           before, "file"))
    return out


PY_DEF = re.compile(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*(?=\()", re.M)
PY_ROUTE = re.compile(r"^[ \t]*@([\w.]+)\.(route|get|post|put|patch|delete|api_route)\(\s*(?:rule\s*=\s*|path\s*=\s*)?"
                      r"[rbuRBU]*(['\"])([^'\"\n]*)\3", re.M)
PY_ROUTER = re.compile(r"^[ \t]*(\w+)\s*=\s*(?:\w+\.)?(?:Blueprint|APIRouter|Namespace)\s*(?=\()", re.M)
PY_DI = {"self", "cls", "request", "req", "db", "session", "current_user", "user", "background_tasks", "response",
         "settings", "args", "kwargs", "cursor", "conn"}


def _py_def_span(text: str, m: re.Match) -> tuple[int, int, str]:
    indent = len(m.group(1).expandtabs())
    p = m.end()
    q = _close(text, p, py=True, limit=8_000)
    params = text[p + 1:q - 1]
    i = text.find("\n", q)
    if i < 0:
        return m.start(), len(text), params
    i += 1
    n = len(text)
    while i < n:
        j = text.find("\n", i)
        j = n if j < 0 else j
        line = text[i:j].expandtabs()
        s = line.strip()
        if s and not s.startswith("#") and len(line) - len(line.lstrip()) <= indent:
            return m.start(), i, params
        i = j + 1
    return m.start(), n, params


def _py_params(params: str) -> tuple[str, ...]:
    out, depth, cur = [], 0, ""
    for ch in params + ",":
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            cur = cur.strip()
            if cur and "Depends(" not in cur and "Security(" not in cur:
                name = re.match(r"\*{0,2}(\w+)", cur)
                kind = re.match(r"\*{0,2}\w+\s*:\s*([\w.]+)", cur)
                if name and (name.group(1) not in PY_DI or name.group(1) in ("req", "request", "args") and kind and kind.group(1).split(".")[-1] not in ("Request", "HttpRequest", "HTTPConnection", "WebSocket", "Any", "WSGIRequest", "Namespace", "tuple")):
                    out.append(name.group(1))
            cur = ""
        else:
            cur += ch
    return tuple(out)


def _decorators_above(text: str, pos: int) -> str:
    lines = text[max(0, pos - 2000):pos].split("\n")[:-1]
    keep = []
    for line in reversed(lines):
        if line.strip().startswith("@") or (keep and line.strip() and not line.strip().startswith(("def ", "class "))
                                             and line.startswith((" ", "\t", ")"))):
            keep.append(line)
            continue
        break
    return "\n".join(reversed(keep))


def _py_handlers(src: Src) -> list[Handler]:
    text, out = src.text, []
    prefixes: dict[str, tuple[str, str]] = {}
    for m in PY_ROUTER.finditer(text):
        args = _call_args(text, m.end(), py=True)
        pre = re.search(r"(?:url_prefix|prefix)\s*=\s*['\"]([^'\"]*)['\"]", args)
        deps = re.search(r"dependencies\s*=\s*\[", args)
        before = _call_args(args, deps.end() - 1, py=True) if deps else ""
        for b in re.finditer(rf"^[ \t]*@{re.escape(m.group(1))}\.before_(?:app_)?request\b[^\n]*\n", text, re.M):
            d = PY_DEF.search(text, b.end())
            if d:
                s, e, _ = _py_def_span(text, d)
                before += text[s:e]
        prefixes[m.group(1)] = (pre.group(1) if pre else "", before)
    app_before = ""
    for b in re.finditer(r"^[ \t]*@(?:app|api)\.before_request\b[^\n]*\n", text, re.M):
        d = PY_DEF.search(text, b.end())
        if d:
            s, e, _ = _py_def_span(text, d)
            app_before += text[s:e]
    seen = set()
    for r in PY_ROUTE.finditer(text):
        d = PY_DEF.search(text, r.end())
        if not d or d.start() in seen:
            continue
        seen.add(d.start())
        start, end, params = _py_def_span(text, d)
        receiver = r.group(1).split(".")[0]
        prefix, guard = prefixes.get(receiver, ("", ""))
        tail = text[r.end():d.start()]
        method = r.group(2).upper()
        if method in ("ROUTE", "API_ROUTE"):
            mm = re.search(r"methods\s*=\s*\[\s*['\"](\w+)", tail)
            method = mm.group(1).upper() if mm else "GET"
        guards = _decorators_above(text, r.start()) + "\n" + tail + "\n" + guard + "\n" + app_before
        out.append(Handler(src, start, end, method, prefix + r.group(4), guards, "route", _py_params(params)))
    name = posixpath.basename(src.rel)
    if not out and (name in ("views.py", "api.py", "viewsets.py") or "/views/" in "/" + src.rel or re.search(r"(?m)^from django\.(?:http|shortcuts) import", text)):
        classes = [(m.start(), _close_class(text, m)) for m in re.finditer(r"^class\s+\w+\s*(?:\([^)]*\))?\s*:", text, re.M)]
        for d in PY_DEF.finditer(text):
            span = _py_def_span(text, d)
            if not re.match(r"\s*(?:self\s*,\s*)?request\b", span[2]):
                continue
            owner = next(((a, b) for a, b in classes if a < d.start() < b), None)
            guards = _decorators_above(text, d.start())
            if owner:
                first_def = text.find("\n    def ", owner[0])
                guards += "\n" + text[owner[0]:first_def if first_def > 0 else owner[1]]
                if mixin := re.match(r"class\s+(\w*(?:Mixin|Base\w*))\b", text[owner[0]:owner[0] + 120]):  # what guards it stands in the views that are made of it
                    guards += "\n" + "\n".join(text[a:b][:1500] for a, b in classes if re.match(rf"class\s+\w+\s*\([^)]*\b{mixin.group(1)}\b", text[a:a + 400]))
            method = d.group(2).upper() if d.group(2) in ("get", "post", "put", "patch", "delete") else "ANY"
            given = tuple(p for p in _py_params(span[2]) if p not in ("self", "request"))  # what the address of the page holds
            out.append(Handler(src, span[0], span[1], method, "", guards, "route", given))
    return out


def _close_class(text: str, m: re.Match) -> int:
    i = text.find("\n", m.end())
    while 0 <= i < len(text):
        j = text.find("\n", i + 1)
        j = len(text) if j < 0 else j
        line = text[i + 1:j]
        if line.strip() and not line.startswith((" ", "\t", "#")):
            return i + 1
        i = j
    return len(text)


# ------------------------------------------------------------------------------------------------ the project

@dataclass
class Project:
    srcs: dict[str, Src]
    deps: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    middleware: str = ""
    global_limit: bool = False
    git: dict | None = None
    ignores: list[tuple[str, list[str]]] = field(default_factory=list)
    limited: list[str] = field(default_factory=list)  # route prefixes a rate limiter is mounted on
    aliases: list[tuple[str, str, str]] = field(default_factory=list)  # "@/": src/
    _role_fns: dict | None = field(default=None, repr=False)
    _finders: dict | None = field(default=None, repr=False)
    _full_rights: set | None = field(default=None, repr=False)
    _owned: frozenset | None = field(default=None, repr=False)
    _cleaners: dict | None = field(default=None, repr=False)
    _html_made: dict = field(default_factory=dict, repr=False)  # {name of a field: whether what the server puts in it is cleaned}
    asked: list = field(default_factory=list, repr=False)  # every route that was looked at, for `--confirm`
    piped: bool | None = field(default=None, repr=False)  # whether a Nest app takes out what a body holds too much

    @property
    def owned(self) -> frozenset[str]:
        """The tables that have a column which says whose a row is."""
        if self._owned is None:
            self._owned = whose.owned_tables(self)
        return self._owned

    @property
    def finders(self) -> dict[str, tuple[str, bool]]:
        if self._finders is None:
            self._finders = _finders(self)
        return self._finders

    @property
    def full_rights(self) -> set[str]:
        """Names of Supabase clients that are made with the service key, which no row rule holds back."""
        if self._full_rights is None:
            self._full_rights = {m.group(1) for s in self.srcs.values() if s.lang in ("js", "py") and not s.test for m in _FULL_RIGHTS.finditer(s.text)}
        return self._full_rights

    @property
    def role_fns(self) -> dict[str, bool]:
        """Functions defined anywhere in the app that decide on a role (name -> takes parameters), followed through
        helpers that call them: a role check kept in a permissions module still guards the route that calls it."""
        if self._role_fns is None:
            self._role_fns = _role_functions(self)
        return self._role_fns

    def role_call(self, text: str) -> bool:
        fns = self.role_fns
        if not fns:
            return False
        for m in CALL.finditer(text):
            takes = fns.get(m.group(1))
            if takes is not None and (m.group(2) is None or not takes):
                return True
        return False

    def role_passed(self, guards: str) -> bool:
        """A role check handed to the route by name: app.get('/admin/users', auth, admin, handler)."""
        fns = self.role_fns
        return bool(fns) and any(m.group(1) in fns for m in re.finditer(r"(?<![\w$.'\"])([\w$]{1,80})\s*(?=[,\])]|$)", guards))

    def ignored(self, rel: str) -> bool:
        result = False
        for base, patterns in self.ignores:
            if base and not rel.startswith(base + "/"):
                continue
            sub = rel[len(base) + 1:] if base else rel
            parts = sub.split("/")
            for raw in patterns:
                neg = raw.startswith("!")
                p = raw[1:] if neg else raw
                p = p.rstrip("/")
                if not p:
                    continue
                if "/" in p.strip("/"):
                    pat = p.lstrip("/")
                    hit = fnmatch.fnmatchcase(sub, pat) or sub.startswith(pat + "/")
                elif p.startswith("/"):
                    hit = fnmatch.fnmatchcase(parts[0], p[1:])
                else:
                    hit = any(fnmatch.fnmatchcase(x, p) for x in parts)
                if hit:
                    result = not neg
        return result


GLOBAL_LIMIT = re.compile(r"\.use\(\s*(?:[\w$]*(?:[lL]imit|[tT]hrottl)\w*\s*[,)]|(?:new\s+)?[\w$.]*[rR]ate_?[lL]imit\w*\s*\(|"
                          r"slowDown\s*\()|default_limits|AXES_|DEFAULT_THROTTLE")
PATH_LIMIT = re.compile(r"\.use\(\s*(['\"`])(/[^'\"`]*)\1\s*,\s*[^;\n]{0,200}?(?:[lL]imit|[tT]hrottl)")
SERVER_DIR = re.compile(r"(?:^|/)(?:server|servers|api|backend|functions|lambdas?|workers?|edge|lib/server|scripts|prisma|"
                        r"db|migrations|supabase|netlify|routes/api|middleware)/", re.I)


NODE_SERVER = re.compile(r"\bmodule\.exports\b|\brequire\(\s*['\"](?:express|koa|fastify|hapi|@hapi/hapi|mongoose|"
                         r"sequelize|pg|mysql2?|fs|child_process|path|http)['\"]\s*\)|\(\s*req\s*,\s*res\b")


def _is_client(rel: str, text: str, kinds: set[str], spa_roots: tuple[str, ...] = ("",)) -> bool:
    low = rel.lower()
    name = posixpath.basename(low)
    ext = posixpath.splitext(name)[1]
    if USE_CLIENT.match(text):
        return True
    if USE_SERVER.match(text) or re.search(r"\.server\.|\+server\.|hooks\.server\.|(?:^|/)(?:middleware|proxy)\.[jt]s$", low):
        return False
    if ext in (".html", ".htm") and not re.search(r"(?:^|/)templates?/", low):
        return True
    if ext in (".vue", ".svelte"):
        return not SERVER_DIR.search(low)
    if re.search(r"(?:^|/)(?:public|static)/", low) and ext in (".js", ".mjs"):
        return True
    if ext not in JS_EXT:
        return False
    if "extension" in kinds or "expo" in kinds:
        return not SERVER_DIR.search(low)
    if kinds & {"vite", "cra"} and "next" not in kinds and not SERVER_DIR.search(low):
        # only inside the browser app's own folder: a backend next to a frontend/ is not browser code
        for root in spa_roots:
            sub = low[len(root) + 1:] if root else low
            if root and not low.startswith(root.lower() + "/"):
                continue
            if re.match(r"src/", sub) or sub in ("main.tsx", "main.jsx", "main.ts", "main.js"):
                return not NODE_SERVER.search(text) and not SERVES.search(text)
    return False


IMPORT_SPEC = re.compile(r"(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^[ \t]*import\s+)(['\"`])([^'\"`\n]{1,200})\1",
                         re.M)
_TAG = re.compile(r"<([A-Z][\w-]{1,80}|[a-z]{1,40}(?:-[a-z\d]{1,40}){1,6})(?=[\s/>])")
DYNAMIC_IMPORTS = re.compile(r"import\.meta\.glob|require\.context\s*\(")
ENTRY_FILE = re.compile(r"(?:^|/)(?:main|index|App|app|server|entry[\w.-]*|_app|_document|root|layout|sw|"
                        r"service-worker|worker|setupTests)\.[\w]+$|\.config\.[\w]+$|(?:^|/)\+[\w.]+$")
ENTRY_DIR = re.compile(r"(?:^|/)(?:app|pages|routes|api|functions|supabase|server|servers|backend|middleware|scripts|"
                       r"bin|netlify|electron|extension|background|content)/")
JS_SPEC_EXT = re.compile(r"\.(?:[cm]?[jt]sx?|vue|svelte|astro)$")


def _aliases(files: dict[str, str]) -> list[tuple[str, str, str]]:
    """(folder the alias applies under, prefix, target folder) from tsconfig/jsconfig paths, plus the usual ones."""
    out = []
    for rel, text in files.items():
        if re.fullmatch(r"(?:.*/)?[tj]sconfig(?:\.\w+)?\.json", rel):
            base = posixpath.dirname(rel)
            for m in re.finditer(r'"([^"*\s]*)\*"\s*:\s*\[\s*"([^"*]*)\*"', text):
                out.append((base, m.group(1), posixpath.normpath(posixpath.join(base, m.group(2) or "."))))
    roots = {posixpath.dirname(r) for r in files if posixpath.basename(r) == "package.json"} or {""}
    for root in roots:
        for prefix, target in (("@/", "src"), ("@/", "."), ("~/", "src"), ("~/", "."), ("$lib/", "src/lib"), ("src/", "src")):
            out.append((root, prefix, posixpath.normpath(posixpath.join(root, target))))
    return sorted(out, key=lambda a: (-len(a[0]), -len(a[1])))


def _dead_files(srcs: dict[str, Src], kinds: set[str]) -> set[str]:
    """Client files nothing in the app reaches: walk the imports from every entry point (server code, framework
    routes and pages, main/index/App files) and return the browser files never reached."""
    js = {r: s for r, s in srcs.items() if s.lang == "js" and not s.test}
    if len(js) < 2 or any(DYNAMIC_IMPORTS.search(s.text) for s in js.values()):
        return set()
    spa = bool(kinds & {"vite", "cra"}) and "next" not in kinds
    key = {}
    for r in js:
        k = JS_SPEC_EXT.sub("", r)
        key.setdefault(k, []).append(r)
        if posixpath.basename(k) == "index":
            key.setdefault(posixpath.dirname(k), []).append(r)

    def candidate(r: str, s: Src) -> bool:
        if ENTRY_FILE.search(r):
            return False
        if spa and re.search(r"(?:^|/)src/pages/", r):
            return True  # an app with a client router imports its pages
        return not ENTRY_DIR.search(r) and (s.client or bool(re.search(r"(?:^|/)(?:components|hooks|views|features|"
                                                                          r"widgets|ui)/", r)))

    cands = {r for r, s in js.items() if candidate(r, s)}
    if not cands or len(cands) == len(js):
        return set()
    aliases = _aliases({r: s.text for r, s in srcs.items()})
    tails: set[str] = set()
    by_tag: dict[str, list[str]] = {}  # <ReviewCard>, which Nuxt and unplugin-vue-components import by themselves
    for r in cands:
        if r.endswith(".vue"):
            inside = JS_SPEC_EXT.sub("", r.split("components/", 1)[-1])
            for name in {posixpath.basename(inside), inside.replace("/", "")}:
                by_tag.setdefault(re.sub(r"[-_]", "", name).lower(), []).append(r)
    reached, todo = set(), [r for r in js if r not in cands]
    while todo:
        r = todo.pop()
        if r in reached:
            continue
        reached.add(r)
        if by_tag and r.endswith(".vue"):
            for tag in set(_TAG.findall(js[r].text)):
                todo.extend(f for f in by_tag.get(re.sub(r"[-_]|^Lazy", "", tag).lower(), ()) if f not in reached)
        for m in IMPORT_SPEC.finditer(js[r].text):
            spec = m.group(2).split("?")[0]
            if spec.startswith("."):
                target = posixpath.normpath(posixpath.join(posixpath.dirname(r), spec))
            else:
                fits = [(p, t) for base, p, t in aliases if spec.startswith(p) and (not base or r.startswith(base + "/"))]
                hit = next((f for f in fits if JS_SPEC_EXT.sub("", posixpath.normpath(posixpath.join(f[1], spec[len(f[0]):]))) in key), fits[0] if fits else None)
                if not hit:
                    tails.add("/".join(spec.split("/")[-2:]))
                    continue
                target = posixpath.normpath(posixpath.join(hit[1], spec[len(hit[0]):]))
            for f in key.get(JS_SPEC_EXT.sub("", target), ()):
                if f not in reached:
                    todo.append(f)
    dead = cands - reached
    return {r for r in dead if not any(JS_SPEC_EXT.sub("", r).endswith("/" + t) for t in tails if "/" in t)}


# A docstring that describes a check is not one. After a line that ends in ":" (a function, a class), or first in the file.
_DOCSTRING = re.compile(r'''(?:\A|(?<=:\n))\s{0,200}[rR]?(?:"""[^"\\]*(?:(?:\\.|"(?!""))[^"\\]*)*"""|\'\'\'[^'\\]*(?:(?:\\.|'(?!\'\'))[^'\\]*)*\'\'\')''', re.S)


def _project(files: dict[str, str], git: dict | None, reach: bool = True) -> Project:
    deps: set[str] = set()
    kinds: set[str] = set()
    for rel, text in files.items():
        name = posixpath.basename(rel)
        if name == "package.json":
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):
                continue
            for key in ("dependencies", "devDependencies", "peerDependencies"):
                if isinstance(data.get(key), dict):
                    deps.update(data[key])
        elif name == "manifest.json" and '"manifest_version"' in text:
            kinds.add("extension")
        elif name in ("requirements.txt", "pyproject.toml"):
            deps.update(re.findall(r"^[^\S\n]*([A-Za-z][\w.-]*)", text, re.M))
        if re.match(r"(?:.*/)?next\.config\.[cm]?[jt]s$", rel):
            kinds.add("next")
        if re.match(r"(?:.*/)?vite\.config\.[cm]?[jt]s$", rel):
            kinds.add("vite")
        if rel.startswith("supabase/") or "/supabase/" in rel:
            kinds.add("supabase")
    for dep, kind in (("next", "next"), ("vite", "vite"), ("react-scripts", "cra"), ("expo", "expo"),
                      ("@supabase/supabase-js", "supabase"), ("@supabase/ssr", "supabase"), ("supabase", "supabase")):
        if dep in deps:
            kinds.add(kind)
    spa_roots = sorted({posixpath.dirname(r) for r, t in files.items()
                        if re.match(r"(?:.*/)?vite\.config\.[cm]?[jt]s$", r)
                        or (posixpath.basename(r) == "package.json" and re.search(r'"(?:vite|react-scripts)"\s*:', t))},
                       key=len, reverse=True) or [""]
    srcs = {}
    for rel, text in files.items():
        lang = _lang(rel)
        code = _DOCSTRING.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), without_comments(text, rel)) if lang == "py" else without_comments(text, rel) if lang == "js" else text
        srcs[rel] = Src(rel, code, lang, _is_client(rel, text, kinds, tuple(spa_roots)), _is_test(rel), raw=text)
    if reach:
        for rel in _dead_files(srcs, kinds):
            srcs[rel].dead = True
        if "vite" in kinds and "next" not in kinds:  # a route file of Next in an app without Next is never asked
            for rel in srcs:
                if re.search(r"(?:^|/)app/(?:.{0,300}/)?route\.[cm]?[jt]s$", rel):
                    srcs[rel].dead = True
    before = [s.text for r, s in srcs.items() if "node_modules" not in r and (re.search(r"(?:^|/)middleware\.[cm]?[jt]s$", r) or
              re.search(r"(?:^|/)proxy\.[cm]?[jt]s$", r) and _NEXT_PROXY.search(s.text))]  # Next.js 16 calls it proxy
    middleware = "\n".join(before)
    limits = [_matched(t) for t in before if re.search(r"(?i)ratelimit|rate_limit|limiter|throttl", t)]
    global_limit = any(not at for at in limits) or any(
        GLOBAL_LIMIT.search(s.text) for s in srcs.values() if s.lang in ("js", "py") and not s.test)
    limited = sorted({m.group(2) for s in srcs.values() if s.lang == "js" and not s.test
                      for m in PATH_LIMIT.finditer(s.text)} | {p for at in limits for p in at})
    ignores = []
    for rel, text in sorted(files.items()):
        if posixpath.basename(rel) == ".gitignore":
            base = posixpath.dirname(rel)
            ignores.append((base, [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]))
    return Project(srcs, deps, kinds, middleware, global_limit, git, ignores, limited, _aliases(files))


_NEXT_PROXY = re.compile(r"['\"]next/server['\"]|\bexport\s+(?:async\s+)?function\s+proxy\b|\bexport\s+const\s+(?:proxy|config)\b|\bNextRequest\b")


def _matched(text: str) -> list[str]:
    """The addresses a Next.js middleware is run for, from its `matcher`; none when that is every address."""
    m = re.search(r"\bmatcher\s*:\s*(?=[\['\"`])", text)
    if not m:
        return []
    out = []
    for said in re.findall(r"['\"`](/[^'\"`\n]*)['\"`]", _value_after(text, m.end())):
        start = re.split(r"[:(*\[]", said)[0].rstrip("/")
        if not start:
            return []
        out.append(start)
    return out


# ------------------------------------------------------------------------------------------------ 1. XSS

SANITIZED = re.compile(r"(?i)\.replace(?:All)?\(\s*(?:/<|/\[[^\]\n]{0,12}<|['\"]<)|sanitiz|purif|escape|encode|\bxss\s*\(|bleach\.clean|markupsafe|strip_?tags|insane\s*\(")
USERISH = re.compile(r"(?i)\b(?:user(?:name)?|display_?name|bio|comment|message|review|nickname|query|search|input|q)\b")
LITERAL = re.compile(r"""^\s*(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`$\\]|\\.|\$(?!\{))*`)\s*(?:;\s*)?$""")


SAFE_HTML = re.compile(r"renderToString|renderToStaticMarkup|sanitiz|purif|escape")
DOM_SOURCE = re.compile(r"location\.(?:hash|search|href)|document\.(?:URL|referrer|cookie)|URLSearchParams|"
                        r"\.searchParams\b|window\.name")


def _constant(expr: str, text: str, depth: int = 0) -> bool:
    """An object or list written out in the code, with nothing in it but words, numbers and names of the same kind."""
    if re.fullmatch(r"[\w$]{1,80}", expr) and depth < 3:
        d = re.search(rf"(?:const|let|var)\s+{re.escape(expr)}\s*(?::[^=\n]{{1,60}})?=\s*(?=[\[{{'\"])", text)
        return bool(d) and _constant(_value_after(text, d.end()).strip(), text, depth + 1)
    if expr[:1] not in "{['\"":
        return False
    bare = re.sub(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`[^`$]*`", "''", expr)
    if "`" in bare or "(" in bare or "..." in bare:
        return False
    left = re.sub(r"(?<![\w$])[\w$]+\s{0,20}:|''\s*:|\b(?:true|false|null|undefined|\d[\w.]*)\b|''|\bas\s+const\b", " ", bare)
    return not re.search(r"[\w$]", left)


def _safe_html(value: str, text: str) -> bool:
    """A value that cannot carry a visitor's markup: a literal, a constant, a ternary of literals, or a name that holds
    React-rendered or sanitized HTML."""
    v = value.strip().rstrip(";,").strip()
    if not v or LITERAL.match(v) or SANITIZED.search(v) or v in ("''", '""', "``"):
        return True
    if v.startswith("JSON.stringify("):
        end = _close(v, len("JSON.stringify"))
        said, then = v[len("JSON.stringify("):end - 1], v[end:]
        if re.match(r"\s*\.replace(?:All)?\(\s*(?:/\[?[^/\n]{0,20}<|['\"]<)", then) or _constant(said.strip().rstrip(","), text):
            return True
    if v.startswith("Object.entries(THEMES)"):
        return True  # the stock shadcn/ui ChartStyle: CSS variables from the developer's chart config
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", v):
        return True
    if re.fullmatch(r"[^?]{1,200}\?\s*(['\"`])[^'\"`$]*\1\s*:\s*(['\"`])[^'\"`$]*\2", v):
        return True
    if re.fullmatch(r"[\w$]+", v):
        d = re.search(rf"(?:const|let|var)\s+{re.escape(v)}\s*(?::[^=\n]{{1,60}})?=\s*([^;\n]{{0,200}})", text)
        if d and (SAFE_HTML.search(d.group(1)) or LITERAL.match(d.group(1)) or LITERAL.match(_value_after(text, d.start(1)))):
            return True
    return False


_RAW_MARKDOWN = re.compile(r"\bmarked\b|\bshowdown\b|\bsnarkdown\b|allowDangerousHtml\s*:\s*true|\bhtml\s*:\s*true")
_CLEAN_MARKDOWN = re.compile(r"\bMarkdownIt\s*\(|\bmarkdown-it\b|\bmicromark\b|\brehype-?[sS]anitize\b")


def _cleaned(value: str, text: str, helpers) -> bool:
    """renderMarkdown(comment.body), where the function takes out what could run."""
    m = re.match(r"\s*(?:await\s+)?([\w$]{1,80})\s*\(", value)
    found = helpers.by_name(m.group(1), text) if m and helpers is not None else []
    return bool(found) and all(SANITIZED.search(f.src.text[f.start:f.end]) or _CLEAN_MARKDOWN.search(f.src.text) and not _RAW_MARKDOWN.search(f.src.text) for f in found)


# computed(() => DOMPurify.sanitize(props.body)), $derived(…), useMemo(() => …, [body]): the value that comes out
_WRAPPED = re.compile(r"\s{0,99}(?:computed|useMemo|createMemo|ref|shallowRef|\$derived(?:\.by)?|\$state|computedAsync|derived|useState|toRef)\s{0,20}(?:<[^<>\n]{1,80}>)?\s{0,20}\(\s{0,99}(?:(?:async\s{0,20})?\([^()]{0,80}\)\s*=>\s*)?")


def _keeps_out_markup(name: str, project: Project) -> bool:
    """Whether every function of this name in the app takes out of its text what could run."""
    if project._cleaners is None:
        project._cleaners = {}
        for s in project.srcs.values():
            if s.lang == "js" and not s.test and (SANITIZED.search(s.text) or _CLEAN_MARKDOWN.search(s.text)):
                whole = bool(_CLEAN_MARKDOWN.search(s.text)) and not _RAW_MARKDOWN.search(s.text)
                for fn, _, start, end, _given in js_functions(s.text):
                    project._cleaners[fn] = project._cleaners.get(fn, True) and (whole or bool(SANITIZED.search(s.text[start:end])))
        for s in project.srcs.values():  # const md = createProseMarkdown(), where another file sets the converter up
            if s.lang != "js" or s.test or ".render(" not in s.text:
                continue
            made = {m.group(1) for m in re.finditer(r"(?:const|let)\s+([\w$]{1,60})\s*=\s*(?:new\s+)?([\w$]{1,80})\(", s.text) if project._cleaners.get(m.group(2)) and re.search(r"(?i)markdown|\bmd", m.group(2))}
            for fn, _, start, end, _given in js_functions(s.text) if made else ():
                if fn not in project._cleaners and re.search(rf"\breturn\s+(?:{'|'.join(map(re.escape, sorted(made)))})\.render(?:Inline)?\(", s.text[start:end]) and s.text[start:end].count("return") == 1:
                    project._cleaners[fn] = True
    return project._cleaners.get(name, False)


def _clean_html(value: str, src: Src, helpers, depth: int = 0) -> bool:
    """Whether HTML that is shown as it is has been cleaned before: here, in a function of the app, or where the server made it."""
    value = value.strip().rstrip(";,").strip()
    if _safe_html(value, src.text) or _cleaned(value, src.text, helpers):
        return True
    if helpers is None or depth > 4 or len(value) > 2000:
        return False
    project = helpers.project
    if wrapped := _WRAPPED.match(value):
        inside = _value_after(value, wrapped.end())
        if inside.startswith("{"):
            inside = next((r for r in re.findall(r"\breturn\s+([^;\n]{1,400})", inside)), "")
        return bool(inside) and _clean_html(inside, src, helpers, depth + 1)
    called = re.match(r"(?:await\s+)?(?:[\w$]{1,60}\.){0,2}([\w$]{1,80})\s*\(", value)
    if called:
        return _keeps_out_markup(called.group(1), project) or bool(re.match(r"[\w$]{1,80}\(\s*\)\s*$", value)) and elsewhere.fixed_text(called.group(1), src, project)
    name = re.fullmatch(r"([\w$]{1,80})(?:\.value)?(?:\s*(?:\?\?|\|\|)\s*(?:''|\"\"|``))?", value)
    if name:
        given = [_value_after(src.text, m.end()) for m in itertools.islice(re.finditer(rf"(?:const|let|var|\$:)\s+{re.escape(name.group(1))}\s*(?::[^=\n]{{1,60}})?=\s*", src.text), 5)]
        if not given and elsewhere.fixed_text(name.group(1), src, project):
            return True
        given = given or elsewhere.filled_later(name.group(1), src.text)
        return bool(given) and all(_clean_html(g, src, helpers, depth + 1) for g in given)
    field = re.fullmatch(r"[\w$]{1,80}(?:\??!?\.[\w$]{1,60}){0,4}\??!?\.([\w$]{0,40}(?:[hH]tml|HTML|[mM]arkup|[rR]endered)[\w$]{0,20})(?:\s*(?:\?\?|\|\|)\s*(?:''|\"\"|``))?", value)
    if not field:
        return False
    key, made = field.group(1), []  # guide.html, which the server filled in: { html: sanitizeHtml(…) }
    if key in project._html_made:
        return project._html_made[key]
    project._html_made[key] = False  # one that is made of itself is made of nothing clean
    rx = re.compile(rf"(?<![\w$.?'\"]){re.escape(key)}\s*(?::\s*(?!\s|[tT]ype\b|[sS]tring\b|text\(|z\.)|(?=[,}}]))")
    for s in project.srcs.values():
        if s.lang != "js" or s.test or key not in s.text:
            continue
        for m in itertools.islice(rx.finditer(s.text), 20):
            before = s.text[max(0, m.start() - 200):m.start()].rstrip()
            if before[-1:] not in ("{", ","):
                continue
            if m.group().rstrip().endswith(":"):
                made.append((_value_after(s.text, m.end()), s))
            elif re.search(rf"(?:const|let|var)\s+{re.escape(key)}\s*(?::[^=\n]{{1,60}})?=", s.text):
                made.append((key, s))
    project._html_made[key] = bool(made) and all(_clean_html(v, s, helpers, depth + 1) for v, s in made[:20])
    return project._html_made[key]


_SERVES_PAGES = re.compile(r"\b(?:HTMLResponse|TemplateResponse|HttpResponse|make_response|text/html|render_template\w*|web\.Response)\b")


_WEB_PROGRAM = re.compile(r"\b(?:fastapi|flask|django|starlette|aiohttp|sanic|quart|tornado|bottle|falcon|litestar|http\.server)\b", re.I)


def _no_browser_near(src: Src, helpers) -> bool:
    """A Python file that renders templates and knows nothing of web pages, and that no web program of the project uses: reports, settings files."""
    if helpers is None or "html" in src.text.lower() or _WEB_PROGRAM.search(src.text) or not re.search(r"\bget_template\s?\(", src.text):
        return False
    stem = posixpath.splitext(posixpath.basename(src.rel))[0]
    named = re.compile(rf"(?<![\w-]){re.escape(stem)}(?![\w-])")
    return not any(s is not src and s.lang == "py" and named.search(s.text) and (_WEB_PROGRAM.search(s.text) or _SERVES_PAGES.search(s.text)) for s in helpers.project.srcs.values())


def _handed_over(value: str, text: str, at: int) -> bool:
    """Whether the HTML is a plain parameter of the function it is shown in, and some caller may give it anything. `const html = "<p>…</p>"`
    in another function of the file says nothing about it."""
    name = value.strip().rstrip(";,").strip()
    if not re.fullmatch(r"[\w$]{1,80}", name) or SANITIZED.search(name):
        return False
    n = re.escape(name)
    last = next(reversed([*re.finditer(rf"(?<![\w$.]){n}(?=\s?(?::[^=,()\n]{{1,60}})?=(?!=))|(?P<given>(?<!\bif)(?<!\bif\s)(?<!while)(?<!while\s)(?<!switch\s)(?<!for\s)\((?:[^(){{}}\n]{{0,200}}(?<![\w$.!]))?{n}(?![\w$])[^(){{}}\n]{{0,200}}\)\s?(?::[^={{\n]{{1,60}})?(?:=>|\{{)|(?<![\w$.]){n}\s?=>)", text[max(0, at - 20_000):at])]), None)
    return bool(last and last.group("given")) and elsewhere.told_safe(name, text) is not True


def _xss(src: Src, out: Out, helpers=None) -> None:
    text = src.text
    if src.lang in ("js", "py"):
        for m in re.finditer(r"\bautoescape\s*[:=]\s*(?:false|False)\b|\bnoEscape\s*:\s*true\b", text):
            if src.lang == "py" and not _SERVES_PAGES.search(text) and (_no_browser_near(src, helpers) or re.search(r"get_template\(\s?f?['\"][^'\"\n]{1,120}(?<!\.html)(?<!\.htm)(?<!html\.j2)(?<!html\.jinja)(?<!html\.jinja2)['\"]", text)):
                continue  # a report in Markdown, a settings file: nothing a browser shows
            out.add(R_XSS, "medium", src, m.start(), "the template engine's escaping is switched off, so every value "
                                                     "a template prints is raw HTML")
    if src.lang == "js" or src.lang == "tmpl":
        for m in re.finditer(r"dangerouslySetInnerHTML\s*=\s*\{", text):
            value = text[m.end():_close(text, m.end() - 1) - 1]
            value = re.sub(r"^\s*\{\s*__html\s*:\s*", "", value).rstrip(" }\n\t,")
            if not _handed_over(value, text, m.start()) and _clean_html(value, src, helpers) or elsewhere.escaped(value, text) or _highlighted(value, text):
                continue
            sev = "high" if JS_SOURCE.search(value) or USERISH.search(value) or re.search(r"\.(?:bio|comment)", value) \
                else "medium"
            if value.lstrip().startswith("JSON.stringify(") and re.search(r"<script\b[^<>]{0,300}application/ld\+json[^<>]{0,300}$", text[max(0, m.start() - 600):m.start()]) and not JS_SOURCE.search(value):
                out.add(R_XSS, "low", src, m.start(), "structured data is written into a script tag: a `</script>` in it would end the tag; add .replace(/</g, '\\u003c')")
                continue
            out.add(R_XSS, sev, src, m.start(), "HTML from data rendered with dangerouslySetInnerHTML")
        dom = _name_rx(re.findall(r"(?:const|let|var)\s+([\w$]+)\s*=\s*[^;\n]{0,160}?(?:" + DOM_SOURCE.pattern + ")",
                                  text))
        for m in re.finditer(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*|\binsertAdjacentHTML\s*\(\s*['\"]\w+['\"]\s*,\s*|"
                             r"\bdocument\.write(?:ln)?\s*\(\s*|\$\([^)\n]{1,80}\)\.html\s*\(\s*", text):
            value = _value_after(text, m.end())
            if not _handed_over(value, text, m.start()) and _clean_html(value, src, helpers) or elsewhere.escaped(elsewhere._whole(text, m.end()) if "insertAdjacent" not in m.group() and "write" not in m.group() and ".html" not in m.group() else value, text) or elsewhere.parsed_on_the_server(text):
                continue
            if elsewhere.servers_own_markup(value, text, m.start()):
                out.add(R_XSS, "low", src, m.start(), "a whole answer of the server is put into the page as HTML: make sure the template it comes from escapes what visitors wrote")
                continue
            sev = "high" if JS_SOURCE.search(value) or DOM_SOURCE.search(value) or (dom and dom.search(value)) \
                else "medium"
            out.add(R_XSS, sev, src, m.start(), "data inserted into the page as HTML")
        for m in re.finditer(r"\bv-html\s*=\s*\"([^\"]+)\"|\{@html\s+([^}]+)\}|bypassSecurityTrust(?:Html|Script|Url|"
                             r"ResourceUrl)\s*\(", text):
            value = m.group(1) or m.group(2) or ""
            if SANITIZED.search(value) or value and _clean_html(value, src, helpers):
                continue
            out.add(R_XSS, "high" if USERISH.search(value) else "medium", src, m.start(), "raw HTML rendering")
        for m in _AS_IT_IS.finditer(text):  # set:html={x} in Astro, innerHTML={x} in Solid, raw(x) in Hono, unsafeHTML(x) in Lit
            called = m.group("call")
            if called in ("raw", "unsafe") and not _RAW_FROM.search(text):
                continue
            value = text[m.end():_close(text, m.end() - 1) - 1]
            if not value.strip() or _clean_html(re.sub(r"(?<!\s)\s+as\s+[\w<>.]{1,40}\s*$", "", value), src, helpers):
                continue
            if value.lstrip().startswith("JSON.stringify(") and "application/ld+json" in text[max(0, text.rfind("<", 0, m.start())):m.end() + len(value) + 200] and not JS_SOURCE.search(value):
                out.add(R_XSS, "low", src, m.start(), "structured data is written into a script tag: a `</script>` in it would end the tag; add .replace(/</g, '\\u003c')")
                continue
            out.add(R_XSS, "high" if USERISH.search(value) or JS_SOURCE.search(value) or _FROM_MARKDOWN.search(value) else "medium", src, m.start(),
                    "HTML from data is put into the page as it is" + (": Markdown may hold HTML of its own, so clean what the converter gives (DOMPurify, sanitize-html)" if _FROM_MARKDOWN.search(value) else ""))
    if src.lang == "tmpl" and not (helpers is not None and elsewhere.plain_text(src, helpers.project)):
        for m in re.finditer(r"\{\{[^{}\n]{1,200}\|\s*safe\b[^{}\n]*\}\}|\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}|"
                             r"<%-(?!\s*include\b)[^%]{1,200}%>|\{\{\{[^}\n]{1,200}\}\}\}|\{!![^!\n]{1,200}!!\}|"
                             r"<\?=?\s*(?:echo\s+)?\$_(?:GET|POST|REQUEST|COOKIE)\b", text):
            token = m.group(0)
            if re.match(r"\{\{\s*form\.\w+\s*\|\s*safe\s*\}\}", token):
                continue  # a Django form field renders its widget, escaping the value itself
            if re.match(r"<%-\s*(?:body|defineContent\s*\(|contentFor\s*\(|blocks?\.|script|style)\b", token):
                continue  # the layout slot (express-ejs-layouts): the view that was rendered, escaped, already
            sev = "high" if USERISH.search(token) or "$_" in token else "medium"
            out.add(R_XSS, sev, src, m.start(), "template prints a value without escaping it")
    if src.lang == "py":
        for m in re.finditer(r"\b(?:Markup|mark_safe|SafeString|render_template_string)\s*\(", text):
            arg = _call_args(text, m.end() - 1, py=True)
            if re.match(r"\s*[rbuRBU]*['\"][^'\"{}%]*['\"]\s*$", arg) or SANITIZED.search(arg):
                continue
            if not m.group().startswith("render") and (kind := _filter_text(text, m.start(), arg)):
                out.add(R_XSS, "high", src, m.start(), f"a template {kind} marks the text it is given as safe HTML: every value it is used on is printed as markup, a visitor's comment too")
                continue
            held = re.match(r"\s*([A-Za-z_]\w*)\s*(?:,|$)", arg)
            if held:  # page = f"<h1>Hello {name}</h1>"; return render_template_string(page)
                near = re.findall(rf"(?m)^[ \t]*{held.group(1)}\s*\+?=\s*([^\n]{{1,400}})$", text[max(0, m.start() - 4000):m.start()])
                arg = next((a for a in near if not SANITIZED.search(a) and (re.match(r"\s*[rR]?[fF]['\"][^\n]*\{", a) or re.search(r"['\"]\s*\+\s*[A-Za-z_]|['\"]\s*%\s*[\w(]|\.format\(", a))), "")
                if not arg:
                    continue
            if re.match(r"\s*[rR]?[fF]['\"]", arg) or re.search(r"\.format\(|%\s*[\w(]|\+", arg) or PY_SOURCE.search(arg):
                out.add(R_XSS, "high", src, m.start(), "HTML or a template built from data and marked safe")


_AS_IT_IS = re.compile(r"\bset:html\s?=\s?\{|(?<![\w$.:])innerHTML\s?=\s?\{|(?<![\w$.])(?P<call>unsafeHTML|unsafeSVG|unsafeStatic|raw|unsafe|htmlSafe|trustHtml|trustAsHtml|bypassSecurityTrustHtml|SafeString)\s?\(|\bnew\s(?:Handlebars|hbs)\.SafeString\s?\(")
_RAW_FROM = re.compile(r"\bimport\s*\{[^{}]{0,300}\b(?:raw|unsafe)\b[^{}]{0,300}\}\s*from\s*['\"](?:hono/(?:html|jsx)|elysia|@elysiajs/html|@kitajs/html|htm|uhtml|lit[\w./-]{0,60}|[\w@./-]{0,40}html[\w./-]{0,40})['\"]")
_FROM_MARKDOWN = re.compile(r"\b(?:marked|markdown\w*|md|mdit|showdown|remark|micromark|snarkdown|converter|commonmark|renderer)\b\s?(?:\.\s?(?:parse\w*|render\w*|makeHtml|process\w*)\s?)?\(", re.I)
_FILTER_ABOVE = re.compile(r"@(?:register\.(filter|simple_tag)|\w{1,40}\.(?:app_)?template_(filter|global)|(?:\w{1,40}\.)?(?:pass_\w{1,30}|contextfilter))\b[^\n]*\n(?:[ \t]*@[^\n]*\n){0,4}[ \t]*def\s+\w+\s*\(\s*(\w+)[^\n]*\n")


def _filter_text(text: str, at: int, arg: str) -> str:
    """"filter" when what is marked safe is the bare value a template filter was given."""
    above = text.rfind("\n@", 0, at)
    m = _FILTER_ABOVE.search(text, above, at) if above >= 0 or text.startswith("@") else None
    if not m or re.search(r"\ndef\s", text[m.end():at]) or not m.group(3) or m.group(3) in ("context", "request"):
        return ""
    value, body = re.escape(m.group(3)), text[m.end():at]
    if SANITIZED.search(body) or re.search(rf"(?m)^[ \t]*{value}\s*=\s*(?:int|float|Decimal)\(|isinstance\(\s*{value}\s*,\s*(?:int|float)", body):
        return ""
    names = {m.group(3)} | {a.group(1) for a in PY_ASSIGN.finditer(body) if re.search(rf"\b{value}\b", a.group(2))}
    whole = re.sub(r"\b(?:int|float|len|date|naturaltime|json\.dumps|floatformat)\([^()\n]*\)", "", arg)
    return (m.group(1) or m.group(2) or "filter").replace("simple_tag", "tag") if any(re.search(rf"(?<![\w.\"']){re.escape(n)}\b", whole) for n in names) else ""


_HIGHLIGHTER = re.compile(r"\bcodeToHtml\s?\(|\b(?:from\s+|import\(\s?)['\"](?:shiki|highlight\.js|prismjs|prism-react-renderer|lowlight|@shikijs)[^'\"\n]*['\"]")


def _highlighted(value: str, text: str) -> bool:
    """What a syntax highlighter has made is kept in a state and shown: `setHtml(await codeToHtml(code))`. It escapes the code."""
    root = re.match(r"\s*([A-Za-z_$][\w$]*)", value)
    if not root or not _HIGHLIGHTER.search(text):
        return False
    kept = re.search(rf"\[\s?{re.escape(root.group(1))}\s?,\s?(set[\w$]+)\s?\]", text)
    if not kept:
        return False
    given = [_call_args(text, m.end() - 1) for m in itertools.islice(re.finditer(rf"(?<![\w$.]){re.escape(kept.group(1))}\s?\(", text), 20)]
    return bool(given) and not any(JS_SOURCE.search(g) for g in given)


# TwiML, RSS, a sitemap, JSON: a browser runs no script in these
_OTHER_TYPE = re.compile(r"(?i)['\"](?:text|application)/(?:xml|rss\+xml|atom\+xml|json|plain|csv|calendar|x-ndjson|event-stream|markdown)\b|<\?xml\b|<Response>")


def _no_html(body: str) -> bool:
    return bool(_OTHER_TYPE.search(body)) and "text/html" not in body


def _html_from_request(value: str, h: Handler) -> bool:
    """Whether an expression is markup with request data pasted into it."""
    if not re.search(r"<[a-zA-Z!]", value) or h.src.lang == "py" and "render_template" in value:
        return False
    v = value.strip()
    if h.src.lang == "js":
        parts = _interpolations(v) if v.startswith("`") else re.split(r"\+", v)[1:]
    else:
        parts = [*(_interpolations(v) if re.search(r"[fF]['\"]", v) else ()), *re.split(r"['\"]\s*[+%]\s*|\.format\(", v)[1:]]
    return any(h.taint.touches(p) and not SANITIZED.search(p) for p in parts)


_SENT_JS = re.compile(r"\bres(?:ponse)?\s*(?:\.\s*(?:status|type|set|header)\([^()\n]{0,80}\)\s*)*\.\s*(?:send|write|end)\s*(?=\()|\bnew\s+Response\s*(?=\()|\bc\.html\s*(?=\()")
_SENT_PY = re.compile(r"\breturn\s+(?=[A-Za-z_'\"(])")
_NO_PAGE = re.compile(r"\s*(?:jsonify|json\w*|JSONResponse|JsonResponse|ORJSONResponse|render\w*|redirect|RedirectResponse|StreamingResponse|FileResponse|send_\w+|abort|url_for|templates\.\w+|JSON)\b", re.I)


def _html_by_name(h: Handler, out: Out, helpers=None) -> None:
    """html = `<h1>Hello ${req.query.name}</h1>`; res.send(html), or return page("Search", html)"""
    body, js = h.body, h.src.lang == "js"
    held: dict[str, int] = {}  # the names that hold markup with request data in it, and where they got it
    for name, value in itertools.islice(assigns(body, js), 400):
        if re.fullmatch(r"[\w$]+", name.strip()) and name.strip() not in held and _html_from_request(value, h):
            held[name.strip()] = body.find(value)
    if not held:
        return
    for m in itertools.islice((_SENT_JS if js else _SENT_PY).finditer(body), 50):
        value = _call_args(body, m.end()) if js else _value_after(body, m.end(), True)
        if _NO_PAGE.match(value) or SANITIZED.search(value):
            continue
        if js and re.match(r"\s{0,40}(?:\)\s{0,40})?(?:;\s{0,40})?(?:\.\s{0,9}|return\s+[\w$]{1,60}\s{0,9}\.\s{0,9})(?:formData|json|text|arrayBuffer|blob)\(", body[m.end() + len(value) + 1:m.end() + len(value) + 120]):
            continue  # new Response(stream).formData() takes a request apart and answers nobody
        around = re.match(r"\s*(?:await\s+)?([\w$.]{1,120})\s*\(", value)
        if around and not re.fullmatch(r"make_response|(?:HTML|Http)?Response", around.group(1)):
            page = helpers.by_name(around.group(1), h.src.text) if helpers is not None else []
            if not page or any(SANITIZED.search(f.src.text[f.start:f.end]) for f in page):
                continue  # a function that is not known, or one that escapes
        for name in _NAMES_IN.findall(value):
            if name in held:
                out.add(R_XSS, "high", h.src, h.start + max(0, held[name]), "request data written into an HTML response")
                return


def _xss_handler(h: Handler, out: Out, helpers=None) -> None:
    text, t = h.src.text, h.taint
    if _no_html(h.body):
        return
    _html_by_name(h, out, helpers)
    if h.src.lang == "js":
        for m in re.finditer(r"\bres\.(?:send|write|end)\s*\(", text[h.start:h.end]):
            pos = h.start + m.end() - 1
            arg = _call_args(text, pos)
            if not re.search(r"<[a-zA-Z]", arg) or SANITIZED.search(arg):
                continue
            parts = _interpolations(arg.strip()) if arg.strip().startswith("`") else re.split(r"\+", arg)[1:]
            if any(t.touches(p) and not SANITIZED.search(p) for p in parts):
                out.add(R_XSS, "high", h.src, h.start + m.start(), "request data written into an HTML response")
    else:
        for m in re.finditer(r"\breturn\s+[rR]?[fF](['\"]{1,3})", text[h.start:h.end]):
            line = h.src.line_text(h.start + m.start())
            if not re.search(r"<[a-zA-Z]", line):
                continue
            if any(t.touches(p) and not SANITIZED.search(p) for p in _interpolations(line)):
                out.add(R_XSS, "high", h.src, h.start + m.start(), "request data written into an HTML response")


# ------------------------------------------------------------------------------------------------ 2. IDOR

PRIVATE = re.compile(r"(?i)order|invoice|payment|message|document|\bdocs?\b|file|note|profile|account|\busers?\b|address|"
                     r"ticket|chat|conversation|booking|reservation|transaction|subscription|receipt|attachment|upload|"
                     r"appointment|patient|contact|card|wallet|secret|statement|record|submission|draft|journal|diary|"
                     r"medical|health|private|inbox|basket|cart|allocation|benefit|salary|payroll|memo")
JS_LOOKUP = re.compile(r"\.\s*(findUnique(?:OrThrow)?|findFirst(?:OrThrow)?|findMany|findById(?:AndUpdate|AndDelete|AndRemove)?|"
                       r"findOne(?:AndUpdate|AndDelete|AndRemove)?|findByPk|findOneBy|find|update|delete|destroy|"
                       r"deleteOne|updateOne|remove|(?<=db\.)patch|(?<=db\.)replace|(?:get|find|fetch|load)\w*By\w*)\s*\(")
ID_KEY = re.compile(r"\b(?:id|_id|uuid|pk|slug)\b|[a-z]Id\b|_id\b")
OWNER_ARG = re.compile(r"(?i)\b(?:user_?id|owner(?:_?id)?|author(?:_?id)?|created_?by|tenant_?id|org(?:anization)?_?id|"
                       r"team_?id|account_?id|workspace_?id|customer_?id|member(?:_?id|s)?|uid|user)\s*:")
ACCESS_HELPER = re.compile(r"(?i)\b(?:verify|check|assert|ensure|require|can|has|is|user)\w*(?:access|owner|ownership|"
                           r"permission|authori[sz]ed|allowed|owns|member|belongs|participant)\w*\s*\(|\b(?:\w{0,30}[cC]an|can_)(?:_?(?:[eE]dit|[vV]iew|[rR]ead|[wW]rite|[mM]anage|[mM]odify|[dD]elete|[uU]pdate|[sS]ee|[oO]pen))\w{0,40}\s*\(")
ADMIN_GUARD = re.compile(r"(?i)admin|superuser|staff|accounting|\brole|permission")
OWNER_CHECK = re.compile(
    r"\.(?:user_?[iI]d|owner(?:_?[iI]d)?|author_?[iI]d|created_?[bB]y|tenant_?[iI]d|org_?[iI]d|organization_?[iI]d|"
    r"team_?[iI]d|account_?[iI]d|workspace_?[iI]d|customer_?[iI]d|uid)\s*(?:!==?|===?)(?!=|\s*(?:null|undefined|true|false|void|['\"`]))|(?:!==?|===?)\s*[\w$.?]*\."
    r"(?:user_?[iI]d|owner(?:_?[iI]d)?|author_?[iI]d|uid)\b|\b(?:authorize|assertOwner\w*|checkOwnership|isOwner|"
    r"canAccess|checkAccess|requireOwner\w*|ability\.can|enforce)\b|\bcan\s*\(|\b(?:isAdmin|is_admin|requireAdmin|"
    r"admin_required|requireRole)\b|role\s*(?:!==?|===?)")
MUTATION = re.compile(r"(?i)update|delete|destroy|remove|patch|replace")
# What names the record: a name, or the request read in place.
_GIVEN = r"((?:(?:int|str|UUID|uuid\.UUID)\(\s*)?[\w.]{1,80}(?:\[[^\[\]\n]{1,60}\]|\.get\([^()\n]{1,60}\))?\)?)"
_LOAD = r"(?:\s*\.\s*options\((?:[^()\n]|\([^()\n]{0,200}\)){0,200}\))?\s*"
PY_LOOKUPS = (
    re.compile(rf"\b(\w+)\.query\.(?:get|get_or_404)\(\s*{_GIVEN}\s*\)"),
    re.compile(rf"\bget_object_or_404\(\s*(?:\w+\.(?!objects\b))?(\w+)(?:\.objects(?:\.all\(\))?)?\s*,\s*(?:pk|id|uuid|slug)\s*=\s*{_GIVEN}\s*\)"),
    re.compile(rf"\b(\w+)\.objects\.(?:get|filter)\(\s*(?:pk|id|uuid|slug)\s*=\s*{_GIVEN}\s*\)"),
    re.compile(rf"\b(?:session|db|db\.session)\.get\(\s*(?:\w+\.)?(\w+)\s*,\s*{_GIVEN}\s*\)"),
    re.compile(rf"\b(\w+)\.query{_LOAD}\.\s*filter(?:_by)?\(\s*(?:\w+\.)?(?:id|pk|uuid)\s*==?\s*{_GIVEN}\s*\)"),
    re.compile(rf"\bquery\(\s*(?:\w+\.)?(\w+)\s*\){_LOAD}\.\s*(?:filter(?:_by)?|where)\(\s*(?:\w+\.)?(?:id|pk|uuid)\s*==?\s*{_GIVEN}\s*\)"),
    re.compile(rf"\bselect\(\s*(?:\w+\.)?(\w+)\s*\){_LOAD}\.\s*(?:where|filter|filter_by)\(\s*(?:\w+\.)?(?:id|pk|uuid)\s*==?\s*{_GIVEN}\s*\)"),
    re.compile(r"\b(\w+)\.find_one\(\s*\{\s*['\"]_id['\"]\s*:\s*(?:ObjectId\()?(\w+)"),
)
PY_OWNER = re.compile(
    r"\b(?:user_id|owner_id|author_id|owner|author|created_by|tenant_id|org_id|organization_id|team_id|account_id|"
    r"workspace_id|customer_id|user)\s*(?:==|!=|=)|\.(?:user|owner|author)(?:_id)?\s*(?:==|!=|is\b)|(?:==|!=)\s*"
    r"(?:current_user|request\.user|g\.user)\b|\b(?:has_perm|has_object_permission|check_object_permissions|"
    r"PermissionDenied|Forbidden|is_admin|is_staff|is_superuser|admin_required)\b|abort\(\s*403|"
    r"['\"](?:user|owner|author|tenant|org|team|account|workspace|customer)(?:_?id)?['\"]\s*[:,]\s*(?:(?:str|int|ObjectId|PydanticObjectId|UUID)\(\s*)?(?:await\s+)?(?:current|user|g\.|self\.|request\.|session|uid|owner|auth|me\b|token|claims|payload|ctx|info|tenant|org|team|account|workspace|customer|principal|identity|get_)")
# AuditLog(user_id=current_user.id), log.info("viewed", user=…): says who looked, not whose it is.
_SAYS_WHO = re.compile(r"(?<![\w.])(?:\w{1,40}\.)?(?!Q\b|F\b)[A-Z]\w{1,60}\((?:[^()]|\((?:[^()]|\([^()]{0,200}\)){0,300}\)){0,600}\)|\.objects\.create\([^()]{0,400}\)|\b(?:log|logger|logging|audit\w{0,20}|track\w{0,20}|analytics|metrics|posthog)(?:\.\w{1,30})?\((?:[^()]|\([^()]{0,200}\)){0,400}\)")
# def read(invoice_id: int, user=Depends(current_user)), user = await get_current_user(request), user=user: it says who asks, not whose it is.
_GIVEN_USER = re.compile(r"\b(?:user|owner|author|user_id|account_id)\s*(?::\s*[^=,()\n]{1,80}(?:\[[^\]\n]{0,120}\]\s*)?)?=\s*(?:(?:fastapi\.)?(?:Depends|Security)\s*\(|(?:await\s+)?(?:\w+\.)?(?:get_)?(?:current|auth|logged_in|session)_?\w*\s*\(|"
                         r"(?:await\s+)?(?:auth|verify|require|decode|login)\w*\s*\(|current_user\b(?!\s*\.)|g\.user\b(?!\s*\.)|request\.user\b(?!\s*\.)|user\s*[,)])")
DRF_VIEW = re.compile(r"^class\s+\w+\s*\(([^)]*(?:ModelViewSet|ReadOnlyModelViewSet|RetrieveAPIView|RetrieveUpdateAPIView|"
                      r"RetrieveDestroyAPIView|RetrieveUpdateDestroyAPIView|UpdateAPIView|DestroyAPIView|"
                      r"GenericViewSet)[^)]*)\)\s*:", re.M)


# app.use(permissionsPolicy(…)) sets a header, app.use(loadPermissions) only looks them up: neither stops anybody.
_LOADS_ONLY = re.compile(r"(?i)\bpermissions?[-_]?policy\w*|\b(?:load|attach|set|add|fetch|get|populate|init|log|track|inject)\w{0,30}(?:permission|role)\w*")
_FORM = r"(?:await\s+)?(?:(?:req|request|ctx\.request|ctx|c\.req|event)\.(?:query|params|queryStringParameters{0})\b|(?:req|request|c\.req)\.(?:{1}query|param)\(|(?:\w+\.)?searchParams\b|request\.(?:args|GET|query_params{2})\b)"
_FORM_VALUE = {True: _FORM.format("|body", "json|", "|form|json|POST"), False: _FORM.format("", "", "")}


def _access_helper(body: str) -> bool:
    """canAccess(user, doc), requirePermission('invoices:read'); isAuthorized(req) only asks whether somebody is signed in."""
    for m in itertools.islice(ACCESS_HELPER.finditer(body), 20):
        if not re.search(r"(?i)authori[sz]ed\w*\s*\($", m.group()) or not re.fullmatch(r"\s{0,99}(?:req|request|c|ctx|session|user|token|headers|event)?\s{0,99}(?:,\s{0,99}(?:res|response|next|env)\s{0,99}){0,9}", _call_args(body, m.end() - 1)):
            return True
    return False


def _names_owner(code: str, body: str, whole: bool = True, touches=None) -> bool:
    """{ id, userId: session.user.id } does; { id, userId: req.query.userId } lets the visitor say whose it is. whole: whether the body of
    the request counts too; without the route in sight, something before this function may have put the ID into it."""
    if touches and whose.names_whose([code], touches):
        return True
    form = _FORM_VALUE[whole]
    for m in OWNER_ARG.finditer(code):
        value = _value_after(code, m.end()).strip()
        word = re.fullmatch(r"([\w$]+)(?:\??\.[\w$]+)*", value)
        if re.match(form, value) or word and re.search(rf"(?:\{{[^{{}}\n]{{0,300}}\b{re.escape(word.group(1))}\b[^{{}}\n]{{0,300}}\}}|(?<![\w$.]){re.escape(word.group(1))})\s*=\s*{form}", body):
            continue
        return True
    return bool(re.search(r"(?i)[{,]\s*(?:user_?id|owner_?id|author_?id|tenant_?id|org_?id|team_?id|account_?id|workspace_?id|customer_?id|uid)\s*[,}]", code)
                and not re.search(rf"\{{[^{{}}\n]{{0,300}}\b(?:user_?|owner_?|author_?|tenant_?|org_?|team_?|account_?|workspace_?|customer_?)[iI]d\b[^{{}}\n]{{0,300}}\}}\s*=\s*{form}", body))


_ANY_NAME = re.compile(r"(?i)^(?:this|self|super|model|models|repo|repos|repository|dao|db|database|collection|table|store|record|records|client|prisma|tx|trx|manager|entity|entities|orm|em|query|qb|items?|data|resource|instance|cls|base|knex|storage|service|api|session|conn|connection)$")


def _of_what(what: str, path: str) -> str:
    """The table, or what the address calls it where the code only says `repo`."""
    if what and not _ANY_NAME.match(what):
        return what
    named = [p for p in path.split("/") if re.fullmatch(r"[A-Za-z][\w-]{2,}", p) and not re.fullmatch(r"(?i)api|v\d+|admin|show|edit|get|delete|remove|update", p)]
    return named[-1].replace("-", "_") if named else ""


def _somebodys(h: Handler, project: Project, what: str, mutation: bool, signed: bool, near: str = "") -> str:
    """"sure" where a table says whose its rows are or its name does, "likely" where it takes a sign-in to read what is not there for all, or ""."""
    what = _of_what(what, h.path)
    owned = bool(what) and whose.key(what) in project.owned
    if whose.everybodys(what):
        return "sure" if mutation and owned and signed else ""
    if owned or PRIVATE.search((what if h.method == "POST" else what + " " + h.path) + " " + near):  # POST /order names a product
        return "sure"
    return "likely" if signed and what else ""


def _in_route(h: Handler, at: int) -> tuple[Src, int, str]:
    """Where a route does something, and in which function if it leaves that to one."""
    if not h.outer:
        return h.src, h.start + at, ""
    said = f" ({h.called[1]}() in {h.src.rel}, line {h.src.line(h.start + at)})"
    while h.outer:
        at, h = h.called[0], h.outer
    return h.src, h.start + at, said


# a picture of somebody, the logo of a company, the files under /.well-known: pages of others show them
_SHOWN_TO_ALL = re.compile(r"(?i)(?<![a-z])(?:logos?|avatars?|favicons?|well-?known|og-?images?|opengraph(?:-image)?|sitemap|rss)(?![a-z])")


def _looked_at_who(h: Handler) -> bool:
    """`deleteAttachment({ id, userId })`, which finds the record and then asks for its document with the user: the check stands in the
    function, or in one between it and the route."""
    one: Handler | None = h
    while one is not None and one.outer is not None:
        if one.who and whose.uses_who(one.body, one.who, one.taint.names, assigns(one.body, one.src.lang == "js")):
            return True
        one = one.outer
    return False


def _vouched(h: Handler, touches) -> dict[str, int]:
    """whose.vouched for a function of a route too: the parameters it is given for an ID that the route has checked are checked."""
    ids: dict[str, int] = {}
    if h.outer is not None:
        outer = h.outer

        def before(value: str) -> bool:
            one: Handler | None = outer
            while one is not None:
                if one.taint.touches(value):
                    return True
                one = one.outer
            return False

        checked = _vouched(outer, before)
        for name, said in h.passed:
            if checked and not said.startswith("{") and whose.by_a_vouched(said, checked, h.called[0]):
                ids[name] = 0
    return whose.vouched(h.body, touches, ids)


def _idor(h: Handler, project: Project, out: Out, helpers=None) -> None:
    text, body, t = h.src.text, h.body, h.taint
    context = body + "\n" + h.guards
    if ADMIN_GUARD.search(_LOADS_ONLY.sub(" ", h.guards)) or _access_helper(context if h.outer else body) or project.role_call(context) or project.role_passed(h.guards):
        return  # admins may reach any record; an access helper is the owner check
    if elsewhere.for_machines(context + elsewhere.stands_before(h.src)):
        return  # only the app's own machines get in, with a secret from its settings
    if h.outer and _looked_at_who(h):
        return  # it was told who is asking, and has looked whether they may
    signed = _signed_webhook(h)
    known = whose.signed_in(context)

    def touches(value: str) -> bool:
        one: Handler | None = h
        while one is not None:
            if one.taint.touches(value):
                return True
            one = one.outer
        return False

    if whose.compares(context, touches):
        return
    known_ids: dict[str, int] = {}
    if h.src.lang == "js":
        if OWNER_CHECK.search(context) or _COMPARED.search(context):
            return
        known_ids = _vouched(h, touches)
        for m in JS_LOOKUP.finditer(body):
            name = m.group(1)
            args = _no_comments(_call_args(text, h.start + m.end() - 1)).strip()
            where = re.search(r"\bwhere\s*:\s*\{", args)
            if where:
                selector = args[where.end() - 1:_close(args, where.end() - 1)]
            else:
                selector = _value_after(args, 0)
                receiver = re.search(r"(?<![\w$.])([\w$.]+)\s*$", body[max(0, m.start() - 300):m.start()])
                last = receiver.group(1).split(".")[-1] if receiver else ""
                if name == "find" and not selector.startswith("{"):
                    continue  # Array.prototype.find
                if MUTATION.fullmatch(name) or name in ("deleteOne", "updateOne", "find"):
                    model = last[:1].isupper() or re.search(r"(?i)collection|model|dao|repo|table|store", last) or \
                        (receiver and receiver.group(1).startswith(("db.", "prisma.", "this.prisma", "ctx.db")))
                    if not model:
                        continue  # an instance's own update: record.update({...})
            code = _code_only(selector)
            if not (ID_KEY.search(code) or ID_KEY.search(name)) or not t.touches(code) or _names_owner(code, body, bool(h.path) and not re.search(r"(?i)append|attach|inject|with_?user", h.guards), t.touches):
                continue
            if whose.by_a_secret(selector, h.where) or whose.asked_after(body, m, touches):
                continue
            if whose.among_ones_own(text, h.start + m.start(), t.touches) or known_ids and whose.by_a_vouched(selector, known_ids, m.start()):
                continue
            on = re.search(r"(?<![\w$.])([\w$.]+)\s*$", body[max(0, m.start() - 200):m.start()])
            if name == "findMany" and (not where or not PRIVATE.search(body[max(0, m.start() - 60):m.start()])):
                continue
            if signed and not re.search(r"\bsearchParams\b|\b(?:req|request)\.(?:query|params)\b|\bparams\b", code):
                continue  # the provider signed what it sent: there is no user whose record this could be
            window = body[max(0, m.start() - 60):m.start()]
            mutation = bool(MUTATION.search(name)) or h.method in ("DELETE", "PUT", "PATCH")
            if not mutation and _SHOWN_TO_ALL.search(h.where):
                continue
            private = bool(PRIVATE.search(window) or PRIVATE.search(h.path) or PRIVATE.search(name))
            if not private and not re.search(r"\bslug\b", code):
                theirs = _somebodys(h, project, whose.kept_in(on.group(1), text) if on else "", mutation, known)
                private = theirs == "sure" or theirs == "likely" and not mutation and h.method != "POST"  # a colour is looked up to be bought
            if mutation and (private or re.search(r"(?i)delete|destroy|remove", name) or h.method == "DELETE"):
                sev = "high"
            elif mutation or private:
                sev = "medium"
            else:
                continue
            what = "changes or deletes" if mutation else "returns"
            src, at, by = _in_route(h, m.start())
            out.add(R_IDOR, sev, src, at, f"{h.where} {what} a record by the ID it is sent{by}, with no check that it belongs to the signed-in user")
            return
    else:
        if signed or PY_OWNER.search(_SAYS_WHO.sub(" ", _GIVEN_USER.sub(" ", context))):
            return
        for rx in PY_LOOKUPS:
            for m in rx.finditer(body):
                model, arg = m.group(1), m.group(2)
                if not t.touches(arg):
                    continue
                mutation = h.method in ("DELETE", "PUT", "PATCH") or bool(re.search(r"\.delete\(|\bdelete\(", body))
                if not mutation and not PRIVATE.search(model if h.method == "POST" else model + " " + h.path) and not _somebodys(h, project, model, mutation, known):
                    continue
                src, at, by = _in_route(h, m.start())
                out.add(R_IDOR, "high" if mutation else "medium", src, at, f"{h.where} looks up {model} by the ID in the request{by} with no check that it belongs to the signed-in user")
                return
    if signed:
        return
    for m in _ANY_CALL.finditer(body) if project.finders else ():  # getInvoice(id), which asks for it in another file
        found = project.finders.get(m.group(1))
        if found and m.group(1) in _EVERYDAY and not re.search(r"(?i)(?:service|repo(?:sitory)?|dao|store|manager|model|api|db)s?\.[\w$]+\s*\($", m.group()):
            continue  # seen.delete(id) is a Set's own
        if not found or m.start() and re.search(r"(?:\bdef|\bfunction)\s+$", body[max(0, m.start() - 12):m.start()]):
            continue
        if helpers is not None and helpers.by_name(m.group().removesuffix("(").rstrip(), text):
            continue  # that function is read as a part of this route: pah/handed.py
        what, changes = found
        args = [a for a in _split_args(_call_args(text, h.start + m.end() - 1)) if not re.fullmatch(r"\s*(?:\w+\s*=\s*)?(?:self\.)?(?:db|db_?session|session|conn\w*|tx|pool|engine)\s*", a)]
        if not any(t.touches(a) for a in args) or WHOSE.search(" ".join(args)) or whose.names_whose(args, t.touches) or known_ids and whose.by_a_vouched(", ".join(args), known_ids, m.start()):
            continue
        mutation = changes or h.method in ("DELETE", "PUT", "PATCH")
        if not mutation and not _somebodys(h, project, what, mutation, known) or whose.everybodys(what) and not _somebodys(h, project, what, mutation, known):
            continue
        out.add(R_IDOR, "high" if mutation else "medium", h.src, h.start + m.start(),
                f"{h.where} {'changes or deletes' if mutation else 'returns'} a record of {what[:60]} by the ID it is sent ({m.group(1)[:60]} asks for nothing else), with no check that it belongs to the signed-in user")
        return
    for pos, what, changes, said in lookups(body, h.src.lang != "js", t.touches, project.full_rights):
        mutation = changes or h.method in ("DELETE", "PUT", "PATCH")
        if WHOSE.search(said) or whose.names_whose([said], t.touches) or whose.compares(said, t.touches) or known_ids and whose.by_a_vouched(said + body[pos:pos + 600].split("\n\n")[0], known_ids, pos):
            continue
        if (not mutation or whose.everybodys(what)) and not _somebodys(h, project, what, mutation, known):
            continue
        src, at, by = _in_route(h, pos)
        out.add(R_IDOR, "high" if mutation else "medium", src, at,
                f"{h.where} {'changes or deletes' if mutation else 'returns'} a record of {what[:60]} by the ID it is sent{by}, with no check that it belongs to the signed-in user")
        return


_FULL_RIGHTS = re.compile(r"(?:(?:const|let|var)\s+)?([\w$]{1,60})\s*(?::\s*[\w<>. ]{1,60})?=\s*(?:await\s+)?(?:create_?(?:async_?)?[cC]lient)\s*(?:(?:<[^>\n]{1,80}>)\s*)?\([^;]{0,400}?(?i:service_?role|service_?key)")


def _split_args(args: str) -> list[str]:
    out, depth, last, i, end = [], 0, 0, 0, min(len(args), 4000)
    while i < end:
        c = args[i]
        if c in "'\"`":  # runTool('scale=320:240,fps=10', file)
            i = max(i + 1, _skip_template(args, i, end) if c == "`" else _skip_quote(args, i, c, end))
            continue
        depth += (c in "([{") - (c in ")]}")
        if c == "," and not depth:
            out.append(args[last:i])
            last = i + 1
        i += 1
    return [*out, args[last:]] if args.strip() else []


_EVERYDAY = frozenset(("get", "set", "has", "add", "find", "delete", "remove", "update", "create", "destroy", "load", "save", "read", "push", "fetch", "show", "edit", "patch"))
_ANY_CALL = re.compile(r"(?<![\w$.])(?:[\w$]{1,60}\.){0,3}([\w$]{1,80})\s*\(")


def _finders(project: Project) -> dict[str, tuple[str, bool]]:
    """Functions of the app that find or change one record by an ID they are given and ask for nothing else: name -> (what, whether it
    changes it)."""
    out: dict[str, tuple[str, bool]] = {}
    for s in project.srcs.values():
        if s.test or s.client or s.lang not in ("js", "py"):
            continue
        spans = []
        if s.lang == "js":
            for name, _, start, end, given in js_functions(s.text):
                spans.append((name, s.text[start:end], [re.split(r"[:=?]", p)[0].strip(" {}\n\t") for p in _split_args(given)]))
        else:
            for m in PY_DEF.finditer(s.text):
                start, end, params = _py_def_span(s.text, m)
                spans.append((m.group(2), s.text[start:end], [p for p in _py_params(params) if p not in ("self", "cls")]))
        for name, body, params in spans[:2000]:
            if len(name) < 3 or name in NOT_HELPER or not params or any(WHOSE.search(p) for p in params):
                continue
            if PY_OWNER.search(body) if s.lang == "py" else OWNER_CHECK.search(body) or _COMPARED.search(body):
                continue
            taint = Taint(s.lang, [p for p in params if ID_KEY.search(p) or p.endswith("id")])
            if not taint.names or taint.source(body):
                continue
            hit = next(((what, changes) for _, what, changes, said in lookups(body, s.lang == "py", taint.touches, project.full_rights) if not WHOSE.search(said)), None)
            hit = hit or _found_by_method(body, s.lang, taint)
            if hit:
                out[name] = hit
    return out


def _found_by_method(body: str, lang: str, taint: Taint) -> tuple[str, bool] | None:
    if lang == "py":
        return next(((m.group(1), bool(re.search(r"\.delete\(|\bdelete\(", body))) for rx in PY_LOOKUPS for m in rx.finditer(body) if taint.touches(m.group(2))), None)
    for m in JS_LOOKUP.finditer(body):
        args = _call_args(body, m.end() - 1)
        receiver = re.search(r"(?<![\w$.])([\w$.]+)\s*$", body[max(0, m.start() - 100):m.start()])
        if receiver and m.group(1) not in ("find", "remove") and taint.touches(args) and not OWNER_ARG.search(args) and (ID_KEY.search(args) or "ById" in m.group(1) or "ByPk" in m.group(1)):
            return receiver.group(1).split(".")[-1], bool(MUTATION.search(m.group(1)))
    return None


# String(inv.userId) !== req.user.id, inv.user.equals(req.user._id), inv.owner.toString() === uid
_COMPARED = re.compile(r"\.(?:user|owner|author|createdBy|created_by|tenant|org|team|account|workspace|customer)(?:_?[iI]d)?(?:\.toString\(\)|\.toHexString\(\)|\s?\)){1,2}\s?(?:!==?|===?)|"
                       r"\.(?:user|owner|author|createdBy|created_by|tenant|org|team|account|workspace|customer)(?:_?[iI]d)?\s?\.\s?equals\s?\(")


_OWNER_METHODS = re.compile(r"(?m)^[ \t]+def[ \t]+(get_queryset|get_object|dispatch|test_func|has_permission|has_object_permission|filter_queryset|check_\w+|initial)\b")
DJANGO_VIEW = re.compile(r"(?m)^class\s+\w+\s*\(([^)]*\b(?:Update|Delete|Detail)View\b[^)]*)\)\s*:")
_NO_OWNER_IN = {"IsAuthenticated", "AllowAny", "IsAuthenticatedOrReadOnly", "permissions", "rest_framework"}


def _looks_at_the_user(cls: str) -> bool:
    """Whether a view narrows down what it serves to who is asking, where that counts: a list of one's own beside it does not."""
    for m in _OWNER_METHODS.finditer(cls):
        after = re.compile(r"(?m)^[ \t]+(?:def|@|async def)\b").search(cls, m.end())
        if re.search(r"\brequest\.(?:user|auth|tenant|org\w*|account|team)\b|\bget_object_for\w*|\bcurrent_user\b|\bPermissionDenied\b", cls[m.end():after.start() if after else len(cls)]):
            return True
    return False


def _view_bases(names: str, project: Project) -> str:
    """The text of the classes of the app that a view is built on."""
    said = []
    for name in set(re.findall(r"\w+", names)):
        if re.search(r"^(?:\w*View(?:Set)?|LoginRequiredMixin)$", name) and name in DJANGO_OWN:
            continue
        for s in project.srcs.values():
            if s.lang == "py" and "class " + name in s.text and (m := re.search(rf"(?m)^class\s+{re.escape(name)}\b[^\n]*:", s.text)):
                said.append(s.text[m.start():_close_class(s.text, m)])
                break
    return "\n".join(said)


DJANGO_OWN = frozenset("UpdateView DeleteView DetailView ModelViewSet ReadOnlyModelViewSet GenericViewSet GenericAPIView RetrieveAPIView RetrieveUpdateAPIView RetrieveDestroyAPIView RetrieveUpdateDestroyAPIView UpdateAPIView DestroyAPIView LoginRequiredMixin".split())


_DEFAULTS = re.compile(r"['\"]DEFAULT_(FILTER_BACKENDS|PERMISSION_CLASSES)['\"]\s*:\s*[\[(]([^\])]{0,2000})")


def _sees_only_ones_own(names, project: Project) -> bool:
    """Whether a filter backend or a permission class of the app compares the rows with whoever is asking."""
    for name in names:
        for s in project.srcs.values():
            if s.lang != "py" or s.test or "class " + name not in s.text:
                continue
            m = re.search(rf"(?m)^[ \t]*class[ \t]+{re.escape(name)}\b[^\n]*:[^\n]*\n", s.text)
            body = s.text[m.start():_close_class(s.text, m)] if m else ""
            if re.search(r"\bdef\s+(?:filter_queryset|has_object_permission)\b", body) and re.search(r"\brequest\.(?:user|auth|tenant|account|org\w*|team|session)\b", body):
                return True
    return False


def _drf_defaults(project: Project) -> set[str]:
    """The filter backends and permission classes the settings put before every view: {"FILTER_BACKENDS:PatientScope", …}."""
    return {f"{m.group(1)}:{said.split('.')[-1]}" for s in project.srcs.values() if s.lang == "py" and "REST_FRAMEWORK" in s.text for m in _DEFAULTS.finditer(s.text)
            for said in re.findall(r"['\"]([\w.]+)['\"]", m.group(2)) if not said.startswith(("rest_framework.", "django_filters."))}


def _drf(src: Src, out: Out, project: Project) -> None:
    """A class that serves records by their ID, in Django and Django REST framework: which of them, if not those of whoever asks?"""
    for m in itertools.islice(itertools.chain(DRF_VIEW.finditer(src.text), DJANGO_VIEW.finditer(src.text)), 400):
        rest = m.re is DRF_VIEW
        cls = src.text[m.start():_close_class(src.text, m)]
        above = src.text[max(0, src.text.rfind("\n\n", 0, m.start())):m.start()]
        q = re.search(r"\b(\w+)\.(?:objects|_default_manager|active|published)\b", cls) or re.search(r"(?m)^[ \t]+model\s*=\s*(\w+)", cls)
        if not q or _looks_at_the_user(cls + "\n" + _view_bases(m.group(1), project)):
            continue
        if re.search(r"UserPassesTest|PermissionRequired|Permission\w*Mixin|Owner|Staff|Admin|Superuser", m.group(1) + above) or re.search(r"\bfilter_backends\s{0,9}=[^\n]{0,300}(?:Owner|User|Tenant|Permission)", cls):
            continue
        perms = re.search(r"permission_classes\s*=\s*[\[(]([^\])]*)", cls)
        filters = re.search(r"\bfilter_backends\s*=\s*[\[(]([^\])]*)", cls)
        if rest:
            before = {d.partition(":")[2] for d in _drf_defaults(project) if not (filters if d.startswith("FILTER") else perms)}
            before |= set(re.findall(r"[A-Z]\w+", (filters.group(1) if filters else "")))
            if before and _sees_only_ones_own(before, project):
                continue
        named = set(re.findall(r"\w+", perms.group(1))) if perms else set()
        if named - _NO_OWNER_IN or re.search(r"\bdef\s+get_permissions\b", cls):
            continue
        writes = "ReadOnly" not in m.group(1) and not re.search(r"Retrieve(?:API)?View\b|\bDetailView\b", m.group(1))
        signed = bool(named & {"IsAuthenticated"}) or "LoginRequired" in m.group(1) or "login_required" in above
        if not rest and not signed and not writes:
            continue  # a page of the site
        what = q.group(1)
        private = bool(PRIVATE.search(what)) and not whose.everybodys(what) or whose.key(what) in project.owned and (writes or not whose.everybodys(what))
        if not private and not writes and not (signed and not whose.everybodys(what)):
            continue
        out.add(R_IDOR, "high" if private and writes else "medium", src, m.start() + q.start(),
                f"every {what} is served by its ID to any user {'the permission classes let in' if rest else 'who is signed in' if signed else 'at all'}; keep those of whoever asks in get_queryset (filter by request.user)")


# ------------------------------------------------------------------------------------------------ 3. admin routes

ROLE = re.compile(
    r"(?i)\b(?:is_?admin|requireAdmin|require_admin|adminOnly|admin_only|ensureAdmin|checkAdmin|verifyAdmin|withAdmin|"
    r"admin_required|isSuperuser|is_superuser|is_staff|staff_member_required|superuser_required|has_?role|"
    r"roles?_required|require_?role|checkRole|IsAdminUser|has_perm|permission_required|authorize)\b|\.role\b|"
    r"\brole\s*(?:!==?|===?|==|!=|\bin\b)|roles?\.includes\s*\(|['\"]admin['\"]|\brequireRoles?\b|\bpermissions?\b")
AUTH = re.compile(
    r"(?i)\b(?:requireAuth\w*|require_?auth\w*|isAuthenticated|is_authenticated|ensureAuth\w*|authenticate\w*|"
    r"login_required|jwt_required|verify_?token|verifyJWT|getServerSession|getSession|currentUser|current_user|withAuth|"
    r"clerkMiddleware|auth\.protect|getAuth|requireUser|protect|passport|get_current_user|getUser|auth)\b")
DB_ACCESS = re.compile(r"\b(?:prisma|db|knex|sql|pool|supabaseAdmin|mongoose|drizzle)\s*\.\s*\w+|\.from\(\s*['\"]|"
                       r"\b[A-Z]\w*\.(?:find\w*|query|objects|all)\b")
ADMIN_PATH = re.compile(r"(?i)(?:^|/)admin(?!-?_?consent)(?:/|$|[^\w])")


CALL = re.compile(r"(?<![\w$.])([\w$]+)\s*\(\s*(\))?")
JS_FN_DEF = re.compile(r"(?<![\w$.])(?:async\s+)?function\s*(?:\*\s*)?([\w$]+)\s*(?=\()"
                       r"|(?<![\w$.])(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]{1,80})?=\s*(?:async\s+)?"
                       r"(?:function\s*(?:[\w$]{1,80}\s*)?)?(?=\()")
# Functions kept in a class, an object or on exports: `async load(id) {`, `load: (id) => …`, `load = async (id) => …`, `exports.load = …`.
_JS_MEMBER = re.compile(r"(?m)^[ \t]{0,12}(?:(?:public|private|protected|static|async|override|readonly)[ \t]{1,9}){0,4}((?:module\.)?exports\.)?([A-Za-z_$][\w$]{1,80})\s{0,9}(?:(?=\()"
                        r"|(?::[^=\n(]{1,80})?[:=]\s{0,9}(?:async\s{1,9})?(?:function\s{0,9}(?:[\w$]{1,80}\s{0,9})?)?(?=\(|[\w$]{1,60}\s{0,9}=>))")
_JS_DEFAULT = re.compile(r"\bexport\s+default\s+(?:async\s+)?(?:function\s*)?(?=\()|\bmodule\.exports\s*=\s*(?:async\s+)?(?:function\s*)?(?=\()")
_JS_CLASS = re.compile(r"\bclass\s+([\w$]{1,80})\b[^{};\n]{0,200}\{")
_NOT_A_NAME = frozenset(("if", "for", "while", "switch", "catch", "function", "constructor", "return", "else", "do", "try", "with", "await", "super", "import", "export", "typeof", "new"))


@lru_cache(maxsize=256)
def js_functions(text: str) -> tuple[tuple[str, bool, int, int, str], ...]:
    """(name, whether it is called on something, body start, body end, parameters) of the functions of a file, each read once."""
    out, work, enough = [], 0, 4_000_000 + 20 * len(text)  # brackets nobody closes make every function as long as the rest of the file
    for m in itertools.islice(itertools.chain(JS_FN_DEF.finditer(text), _JS_DEFAULT.finditer(text), _JS_MEMBER.finditer(text)), 4000):
        member = m.re is _JS_MEMBER
        name = "default" if m.re is _JS_DEFAULT else m.group(2) if member else m.group(1) or m.group(2)
        if name in _NOT_A_NAME:
            continue
        if work > enough:
            break
        if text[m.end():m.end() + 1] != "(":  # load: id => …
            arrow = text.find("=>", m.end())
            span = _fn_span("(" + text[m.end():arrow].strip() + ")" + text[arrow:arrow + 20_000], 0) if arrow > 0 else None
            if span:
                shift = arrow - len("(" + text[m.end():arrow].strip() + ")")
                out.append((name, not m.group(1), m.end(), max(m.end(), span[1] + shift), span[2]))
            continue
        span = _fn_span(text, m.end())
        work += 200 + (span[1] - m.end() if span else 0)
        if not span:
            continue
        if member:
            after = m.end() + len(span[2]) + 2
            arrow = "=>" in text[after:max(after, span[0]) + 1] if text[span[0]:span[0] + 1] == "{" else bool(re.match(r"\s*(?::[^=;{]{1,200})?=>", text[after:after + 300]))
            if not arrow and text[span[0]:span[0] + 1] != "{":
                continue  # a call, not a function
        out.append((name, member and not m.group(1), *span))
    return tuple(out)


DECIDE = re.compile(r"\b(?:if|return|assert|throw|raise|abort|unless|elif|redirect|unauthori[sz]ed|forbidden)\b|"
                    r"\?\?|&&|\|\||\b40[13]\b")
NOT_HELPER = {"GET", "POST", "PUT", "PATCH", "DELETE", "handler", "default", "get", "post", "use", "main", "render",
              "middleware", "app", "route", "next"}


def _statement(expr: str) -> str:
    """An arrow function's expression body up to the end of its statement: the first line break outside brackets
    (code without semicolons would otherwise run on into the next function)."""
    depth = 0
    for i, ch in enumerate(expr):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return expr[:i]
        elif ch in "\n;" and depth <= 0 and expr[:i].strip():
            return expr[:i]
    return expr


def _role_functions(project: Project) -> dict[str, bool]:
    bodies: dict[str, list[tuple[str, bool]]] = defaultdict(list)
    for s in project.srcs.values():
        if s.test or s.lang not in ("js", "py") or s.client:
            continue
        text = s.text
        if s.lang == "js":
            for name, method, *span in js_functions(text):
                if not method and len(name) > 2 and name not in NOT_HELPER:
                    body = text[span[0]:span[1]]
                    if not body.lstrip().startswith("{"):
                        body = "return " + _statement(body)  # an arrow function's expression is what it returns
                    bodies[name].append((body, bool(span[2].strip())))
        else:
            for m in PY_DEF.finditer(text):
                if m.group(2) in NOT_HELPER or len(m.group(2)) <= 2:
                    continue
                start, end, params = _py_def_span(text, m)
                params = [p for p in _py_params(params) if p not in ("self", "cls")]
                bodies[m.group(2)].append((text[start:end], bool(params)))
    role: dict[str, bool] = {}
    for name, defs in bodies.items():
        for body, takes in defs:
            if any(ROLE.search(ln) and DECIDE.search(ln) and _asks_role("", ln) for ln in body.splitlines()):
                role[name] = takes
    for _ in range(2):  # a helper that calls a role check is one too
        for name, defs in bodies.items():
            if name in role:
                continue
            for body, takes in defs:
                if any(c.group(1) in role and c.group(1) != name and DECIDE.search(body) for c in CALL.finditer(body)):
                    role[name] = takes
    return role


USER_LIST = re.compile(r"\b(?:User|Users|UserModel|userModel|db\.users?|db\.User|models\.User|prisma\.user)\s*\.\s*"
                       r"(?:find|findAll|findMany)\s*\(\s*(?:(?:\{\s*\})\s*)?[,)]|\bUser\.objects\.all\(\)|"
                       r"\bUser\.query\.all\(\)|\bquery\(\s*User\s*\)\.all\(\)")


_ROLE_NAMED = re.compile(
    r"(?i)\b(?:is_?admin|requireAdmin|require_admin|adminOnly|admin_only|ensureAdmin|checkAdmin|verifyAdmin|withAdmin|admin_required|isSuperuser|is_superuser|is_staff|"
    r"staff_member_required|superuser_required|has_?role|roles?_required|require_?roles?|checkRole|IsAdminUser|has_perm|permission_required|authorize)\b")
_ROLE_WORD = r"(?:\broles?\b|\bpermissions?\b|\bis_?[aA]dmin\b|['\"](?:super_?)?admin['\"])"
# A role that decides: compared, looked for in a list, asked for in the query that finds the user, or handed to a function that guards.
_ROLE_DECIDES = re.compile(
    rf"(?i){_ROLE_WORD}[\])?!]*\s*(?:!==?|===?|\bnot\s+in\b|\bin\b)|(?:!==?|===?|\bnot\s+in\b|\bin\b)\s*[\w$.?\[(]*{_ROLE_WORD}|{_ROLE_WORD}[^\n;]{{0,40}}\.(?:includes|has|some|every|any|contains|issubset|intersection)\s*\(|"
    rf"\.(?:includes|has|some)\(\s*[^()\n]{{0,80}}{_ROLE_WORD}|\bwhere\s*:\s*\{{[^}}\n]{{0,200}}{_ROLE_WORD}|\.eq\(\s*['\"](?:role|is_admin)['\"]|"
    rf"\b(?:if|unless|elif|assert|while)\b[^\n]{{0,200}}{_ROLE_WORD}|(?<![\w$])\w*(?:role|auth|perm|guard|access|allow|protect|require|ensure|check|\bcan)\w{{0,60}}\(\s*[^()\n]{{0,200}}{_ROLE_WORD}")
_ROLE_SHOWN = re.compile(r"</?[a-zA-Z][^\n]{0,300}\brole\b|\brole\b[^\n]{0,300}</[a-zA-Z]")


def _asks_role(guards: str, body: str) -> bool:
    """Whether a route or page asks for a role. Showing one (`<td>{u.role}</td>`) or setting one (`data: { role: 'admin' }`) asks nothing."""
    if ROLE.search(guards):
        return True
    for line in body.split("\n"):
        if _ROLE_NAMED.search(line) and (DECIDE.search(line) or re.search(r"(?i)\b(?:is_?admin|has_?role|require\w*|ensure\w*|check\w*|verify\w*|authorize|has_perm)\s*\(", line)) \
                and not re.search(r"(?i)\bdata\s*:\s*\{[^}\n]{0,200}\bis_?admin\b|</[a-zA-Z]", line):
            return True
        if _ROLE_DECIDES.search(line) and not (_ROLE_SHOWN.search(line) and not re.search(r"\b(?:redirect|notFound|throw|return\s+null)\b", line)):
            return True
    return False


def _user_list(h: Handler, project: Project, out: Out) -> None:
    """An admin function without /admin in its path: every user account, to anyone who can call the route."""
    if h.kind != "route" and not (h.kind == "action" and (h.path or "").startswith("query:")) or ADMIN_PATH.search(h.path or "") or h.src.client:
        return
    body = h.body
    m = USER_LIST.search(body)
    context = h.guards + "\n" + body
    if not m or _asks_role(h.guards, body) or ADMIN_CHECK.search(context) or project.role_call(context) or project.role_passed(h.guards):
        return
    # the list must reach the response: sent as it is, or put into what is sent
    line = h.src.line_text(h.start + m.start())
    held = re.search(r"([\w$]+)\s*=\s*(?:await\s+)?$", body[max(0, m.start() - 80):m.start()])
    if not held:  # UserModel.findAll().then(users => ...)
        held = re.match(r"\s*\.then\(\s*(?:\(\s*)?([\w$]+)", body[_close(body, body.find("(", m.start())):])
    sent = re.search(r"\b(?:res\.(?:json|send|render|status\([^)]*\)\.(?:json|send))|jsonify|Response|JsonResponse|"
                     r"render|return)\b", line)
    sent = sent or re.search(r"=>\s{0,99}(?:await\s{1,9})?[\w$.]{0,80}$", body[max(0, m.start() - 200):m.start()])  # .query(({ ctx }) => ctx.prisma.user.findMany())
    if not sent and held:
        name = re.escape(held.group(1))
        after = body[m.end():]
        sent = re.search(rf"\b(?:res\.\w+|jsonify|Response|JsonResponse|render|return)\b[^\n;]{{0,400}}(?<![\w$.]){name}\b"
                         rf"(?!\s*\.\s*(?:length|count))|\.\w+\s*=\s*{name}\b|\b\w+\s*:\s*{name}\b", after)
    if not sent:
        return
    out.add(R_ADMIN, "medium", h.src, h.start + m.start(), f"{h.where} hands every user account to whoever can call "
                                                           "it: listing all users is an admin function, with no admin "
                                                           "check here")


def _admin_handler(h: Handler, project: Project, out: Out) -> None:
    _user_list(h, project, out)
    if not ADMIN_PATH.search(h.path or ""):
        return
    context = h.guards + "\n" + h.body
    if h.src.lang == "js" and h.path.startswith("/") and re.search(r"(?i)admin", project.middleware) and \
            ROLE.search(project.middleware):
        return
    if h.kind == "page":
        layouts = "\n".join(s.text for r, s in project.srcs.items()
                            if posixpath.basename(r).startswith("layout.") and "admin" in r.lower()
                            and h.src.rel.startswith(posixpath.dirname(r) + "/"))
        if (ROLE.search(layouts) or project.role_call(layouts)) and not USE_CLIENT.match(layouts):
            return
        if _asks_role(h.guards, h.body) or project.role_call(context):
            if h.src.client:
                out.add(R_ADMIN, "low", h.src, -1, f"{h.path} checks the role only in the browser; make sure every "
                                                   "admin API checks it on the server too")
            return
        if h.src.client or not DB_ACCESS.search(h.body):
            # a page that loads nothing on the server gives nothing away: what it shows comes from APIs and
            # database policies, which are checked on their own
            out.add(R_ADMIN, "low", h.src, -1, f"{h.path} has no role check; whatever it loads must check the role "
                                               "on the server or in the database policies")
            return
        out.add(R_ADMIN, "high", h.src, -1, f"anyone who types {h.path} gets the admin page: no role check on the "
                                            "server")
        return
    if _asks_role(h.guards, h.body) or project.role_call(context) or project.role_passed(h.guards) or h.src.lang == "js" and elsewhere.layout_asks(h, project, ROLE) or elsewhere.for_machines(context):
        return
    if AUTH.search(context):
        out.add(R_ADMIN, "medium", h.src, h.start, f"{h.where} needs a sign-in but no admin role: any user gets in")
    else:
        out.add(R_ADMIN, "high", h.src, h.start, f"{h.where} has no sign-in or role check: anyone gets in")


JS_IMPORT = r"(?:import\s+(?:\*\s+as\s+)?{n}\s+from\s*|(?:const|let|var)\s+{n}\s*=\s*require\(\s*)(['\"`])(\.[^'\"`]+)\1"


def _resolve(src: Src, spec: str, project: Project) -> Src | None:
    if spec.startswith("."):
        bases = [posixpath.normpath(posixpath.join(posixpath.dirname(src.rel), spec))]
    else:
        bases = [posixpath.normpath(posixpath.join(target, spec[len(prefix):])) for root, prefix, target in project.aliases if spec.startswith(prefix) and (not root or src.rel.startswith(root + "/"))]
    for base in bases:
        for cand in [base] + [base + e for e in (".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs")] + \
                [base + "/index" + e for e in (".ts", ".js", ".mjs")] + ([base[:-3] + ".ts", base[:-3] + ".tsx"] if base.endswith(".js") else []):
            if cand in project.srcs:
                return project.srcs[cand]
    return None


def _router_checks_role(router: Src, project: Project) -> bool:
    text = router.text
    if any(ROLE.search(g.group(1)) or project.role_call(g.group(1)) for g in JS_FILE_GUARD.finditer(text)):
        return True
    regs = [_call_args(text, text.find("(", m.start(2))) for m in JS_ROUTE.finditer(text)]
    return bool(regs) and all(ROLE.search(a) or project.role_call(a) for a in regs)


_PATH_GUARD = re.compile(r"\.use\(\s{0,20}(['\"`])(/[^'\"`\n]{0,200})\1\s{0,20},\s{0,20}([^;\n]{1,300})")


def _admin_mounts(src: Src, project: Project, out: Out) -> None:
    for m in re.finditer(r"\.use\(\s*(['\"`])(/[^'\"`]*admin[^'\"`]*)\1\s*,\s*", src.text, re.I):
        args = _call_args(src.text, src.text.find("(", m.start()))
        guards = args[args.find(",") + 1:]
        if ROLE.search(guards) or project.role_call(guards):
            continue
        # app.use('/api/admin', requireAdmin) on the line above stands before this router as well
        before = " ".join(g.group(3) for g in itertools.islice(_PATH_GUARD.finditer(src.text, 0, m.start()), 100) if (m.group(2) + "/").startswith(g.group(2).rstrip("/") + "/"))
        if before and (ROLE.search(before) or project.role_call(before)):
            continue
        names = re.findall(r"[\w$]+", guards)
        imp = re.search(JS_IMPORT.format(n=re.escape(names[-1])), src.text) if names else None
        router = _resolve(src, imp.group(2), project) if imp else None
        if router and _router_checks_role(router, project):
            continue  # every route of the mounted router checks the role itself
        sev = "medium" if AUTH.search(guards) else "high"
        out.add(R_ADMIN, sev, src, m.start(), f"routes under {m.group(2)} are mounted without a role check")


# ------------------------------------------------------------------------------------------------ 4, 13. keys

PUBLIC_ENV = re.compile(r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY|STORYBOOK)_[A-Z0-9_]+")
SECRET_NAME = re.compile(
    r"SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSWORD|PASSWD|DATABASE_URL|DB_URL|POSTGRES|MONGO(?:DB)?_URI|JWT|WEBHOOK|"
    r"ADMIN_KEY|(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|COHERE|REPLICATE|TOGETHER|PERPLEXITY|DEEPSEEK|"
    r"XAI|OPENROUTER|ELEVENLABS|HUGGINGFACE|HF|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO|AWS|STRIPE_SK|"
    r"SUPABASE_SERVICE)\w*(?:KEY|TOKEN)")
PUBLIC_OK = re.compile(r"PUBLISHABLE|ANON|SITE_KEY|CLIENT_ID|MEASUREMENT|POSTHOG|SENTRY_DSN|FIREBASE_API_KEY|MAPS|MAPBOX|"
                       r"_URL$|_HOST$|_DOMAIN$")
# NEXT_PUBLIC_DISABLE_PASSWORD_LOGIN, VITE_WEBHOOKS_ENABLED: a switch, a length or a limit about a secret is none.
_SWITCH = re.compile(r"_(?:DEMO|ENABLED?|DISABLED?|ALLOW(?:ED)?|SHOW|HIDE|USE|HAS|IS|SUPPORTS?|REQUIRED?|LOGIN|SIGN_?IN|SIGN_?UP|(?:MIN|MAX)_?\w*|LENGTH|LIMIT|COUNT|ONLY|MODE|TTL|TIMEOUT|EXPIRY|DOCS?|PATH|ROUTE|LABEL|NAME)(?:_|$)")
_HOLDS_ONE = re.compile(r"(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|JWT|SERVICE_ROLE)$")
_LISTED_HOST = re.compile(r"(?i)\b(?:connect|script|default|img|frame|child|form)-(?:src|action)\b|Content-Security-Policy|connectSrc|scriptSrc|preconnect|dns-prefetch|allowed_?(?:hosts|origins|domains)")
_ON_OFFER = re.compile(r"\{\s{0,40}(?:[\w$]{1,30}\s?:\s?['\"][^'\"\n]{0,80}['\"]\s?,\s{0,40}){1,4}[\w$]{1,30}\s?:\s{0,40}['\"]https://$")
_CALLS_WITH_KEY = re.compile(r"(?i)\bAuthorization\b|x-(?:api|goog-api)-key|\bBearer\b|\?key=|\bnew\s+(?:OpenAI|Anthropic|Groq|Mistral)\b")
_SHORT_LIVED = re.compile(r"(?i)ephemeral|client_?secret|session_?token|realtime-?token|short-?lived")  # a key for a minute, which the server asks for
PROVIDER_HOST = re.compile(r"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com|"
                           r"api\.mistral\.ai|openrouter\.ai/api|api\.elevenlabs\.io|api\.resend\.com|api\.sendgrid\.com|"
                           r"api\.stripe\.com|api\.replicate\.com|api\.together\.xyz|api\.deepseek\.com|api\.x\.ai")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,4000}\.(eyJ[A-Za-z0-9_-]{10,8000})\.[A-Za-z0-9_-]{20,}")
# The line that opens a private key and what follows it: a regex that strips the line and the hint in a form's field have the line and no key.
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:(?:\\+[rn]|[\s\"'`+,])*(?:Proc-Type|DEK-Info):[^\\\n]{1,80}){0,2}((?:(?:\\+[rn]|[\s\"'`+,]){0,40}[A-Za-z0-9+/=]{8,}){1,80})")
PLACEHOLDER = re.compile(r"(?i)x{5,}|\*{4,}|your|example|dummy|fake|placeholder|sample|redacted|changeme|<|>|\.\.\.|"
                         r"0{8,}|1234567")


def _key_patterns():
    from .checkup import KEY_PATTERNS

    return KEY_PATTERNS


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _real(value: str) -> bool:
    core = re.sub(r"^[a-z]{2,8}[-_](?:[a-z]{2,8}\d{0,2}[-_])?", "", value)
    return not PLACEHOLDER.search(value) and _entropy(core) >= 3.5


def _jwt_claims(token_body: str) -> dict:
    try:
        pad = "=" * (-len(token_body) % 4)
        data = json.loads(base64.urlsafe_b64decode(token_body + pad))
    except (ValueError, TypeError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _service_role(token_body: str) -> bool:
    """A Supabase service-role key, except the published one every local Supabase uses (issuer supabase-demo)."""
    claims = _jwt_claims(token_body)
    return claims.get("role") == "service_role" and claims.get("iss") != "supabase-demo"


AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")


def _secrets(text: str) -> list[tuple[int, str, str]]:
    """(position, kind, first characters) of each real-looking secret in the text."""
    from .checkup import KEY_SIGNS

    found = []
    for kind, rx in _key_patterns():
        if not any(sign in text for sign in KEY_SIGNS.get(kind, ("",))):
            continue
        for m in rx.finditer(text):
            if not _real(m.group(0)):
                continue
            if kind == "AWS" and not any(_entropy(s.group(0)) >= 4.0 for s in
                                         AWS_SECRET.finditer(text, max(0, m.start() - 400), m.end() + 400)):
                continue  # an access key ID alone (as in AWS's own examples) opens nothing without its secret
            found.append((m.start(), f"{kind} key", m.group(0)[:4]))
    for m in JWT.finditer(text) if "eyJ" in text else ():
        if _service_role(m.group(1)):
            found.append((m.start(), "Supabase service-role key", m.group(0)[:4]))
    for m in PRIVATE_KEY.finditer(text) if "PRIVATE KEY" in text else ():
        body = re.sub(r"\\+[rn]|[^A-Za-z0-9+/=]", "", m.group(1))
        if re.match(r"MI[IJ][A-Z]", body) and len(body) * 3 // 4 < int.from_bytes(base64.b64decode(body[:8])[2:4], "big") // 2:
            continue  # it says how long it is, and less than half of that is there: the hint in a form's field
        if len(body) >= 60 and not re.search(r"(.)\1{9}", body) and not text.startswith(("...", "…"), m.end()):
            found.append((m.start(), "private key", "----"))
    return found


LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=.]{32,}")


def _mask(line: str) -> str:
    """A line of code safe to print: every key-shaped value cut to its first four characters."""
    def cut(m: re.Match) -> str:
        return m.group(0)[:4] + "…"
    for _, rx in _key_patterns():
        line = rx.sub(cut, line)
    line = JWT.sub(cut, line)
    return LONG_TOKEN.sub(lambda m: cut(m) if _entropy(m.group(0)) >= 3.5 else m.group(0), line)


# What a framework puts into the program it sends to every visitor, by the block of its settings.
_SHIPPED = re.compile(r"(?<![\w$.])[\"']?(?P<block>public|publicRuntimeConfig|env|define|extra|ENV)[\"']?\s?:\s?\{|\bnew\s(?:webpack\.)?(?P<plugin>DefinePlugin|EnvironmentPlugin)\s?\(\s?[\[{]|\bwindow\.(?P<window>\w{0,20}(?:ENV|env|config|CONFIG)\w{0,20})\s?=\s?[^\n]{0,60}?\{")
_TAKES_ENV = re.compile(r"(?:process\.env|import\.meta\.env|\benv|Deno\.env\.get|Bun\.env)\s?(?:\.\s?|\[\s?['\"]|\(\s?['\"])([A-Z][A-Z0-9_]{2,60})")
_WHERE = {"public": ("nuxt.config", "runtimeConfig.public"), "publicRuntimeConfig": ("next.config", "publicRuntimeConfig"), "env": ("next.config", "env"), "define": ("vite.config vitest.config rspack.config rsbuild.config tsup.config esbuild build", "define"),
          "extra": ("app.config app.json", "extra")}
_MODEL_KEY = re.compile(r"(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|COHERE|REPLICATE|TOGETHER|PERPLEXITY|DEEPSEEK|XAI|OPENROUTER|ELEVENLABS|HUGGINGFACE|HF|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO|STRIPE|AWS|SUPABASE_SERVICE)\w{0,60}(?:KEY|TOKEN|SECRET)")


def _shipped_settings(src: Src, out: Out) -> None:
    """A secret handed to the block of a framework's settings that ends up in the browser: `runtimeConfig.public` of Nuxt, `env` of Next.js,
    `define` of Vite, `extra` of Expo, `window.ENV` of Remix. The name of the variable has no prefix that would show it."""
    text, base = src.text, src.rel.rsplit("/", 1)[-1].lower()
    if "env" not in text:
        return  # every way to take a setting has the word in it
    for m in _SHIPPED.finditer(text):
        block = m.group("block")
        if block and block != "ENV":
            files, called = _WHERE[block]
            if not base.startswith(tuple(files.split())) or block == "public" and "runtimeConfig" not in text[:m.start()]:
                continue
        elif block == "ENV":
            called = "ENV, which the page gives to the browser"
            if "window.ENV" not in text and not re.search(r"\b(?:loader|getServerSideProps)\b", text):
                continue
        else:
            called = m.group("plugin") or "window." + m.group("window")
        body = text[m.end():_close(text, m.end() - 1) - 1]
        for e in _TAKES_ENV.finditer(body[:20_000]):
            if (SECRET_NAME.search(e.group(1)) or _MODEL_KEY.search(e.group(1))) and not PUBLIC_OK.search(e.group(1)):
                # what Next.js and a bundler write in only reaches the browser where a page names it
                sure = block in ("public", "publicRuntimeConfig", "extra", "ENV") or m.group("window") or _MODEL_KEY.search(e.group(1))
                out.add(R_BROWSER_KEY, "high" if sure else "medium", src, m.end() + e.start(), f"{e.group(1)} is a secret, and `{called}` puts it into what every visitor's browser gets", evidence=e.group(1))


def _browser_keys(src: Src, out: Out) -> None:
    text = src.text
    if src.lang in ("js", "tmpl", "env", "other"):
        for m in PUBLIC_ENV.finditer(text):
            name = m.group(0)
            if SECRET_NAME.search(name) and not PUBLIC_OK.search(name) and not (_SWITCH.search(name) and not _HOLDS_ONE.search(name) or "_DEMO_" in name):
                out.add(R_BROWSER_KEY, "high", src, m.start(), f"{name} is a secret, but its prefix puts it in the "
                                                               "browser bundle", evidence=name)
        if src.lang == "env":
            for m in re.finditer(r"^[ \t]*(?:export[ \t]+)?((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|"
                                 r"GATSBY)_\w+)[ \t]*=[ \t]*['\"]?([^'\"\s#]+)", text, re.M):
                if not SECRET_NAME.search(m.group(1)) and _secrets(m.group(2)) and not PUBLIC_OK.search(m.group(1)):
                    out.add(R_BROWSER_KEY, "high", src, m.start(), f"{m.group(1)} holds a secret key and is shipped to "
                                                                   "the browser", evidence=m.group(1))
    if src.lang in ("js", "other"):
        _shipped_settings(src, out)
    if src.lang == "js":
        for m in re.finditer(r"dangerouslyAllowBrowser\s*:\s*true", text):
            out.add(R_BROWSER_KEY, "high", src, m.start(), "the AI SDK is told to run in the browser, so its API key "
                                                           "is there too")
    if src.client:
        for m in PROVIDER_HOST.finditer(text):
            if _ON_OFFER.search(text[max(0, m.start() - 160):m.start()]) and not _CALLS_WITH_KEY.search(text):
                continue  # { name: "Mistral", apiUrl: "https://api.mistral.ai/v1" }: a list to choose from, sent to the app's own server
            if _LISTED_HOST.search(text[max(0, m.start() - 400):m.end() + 60]) or "realtime" in text[m.end():m.end() + 80].lower() and _SHORT_LIVED.search(text):
                continue
            out.add(R_BROWSER_KEY, "high", src, m.start(), f"browser code calls {m.group(0)} directly, so the key that "
                                                           "call needs is in the page")
        for m in re.finditer(r"\bnew\s+(?:OpenAI|Anthropic|Groq|Stripe|Mistral|Replicate)\s*\(|service_?role|"
                             r"SERVICE_ROLE", text):
            out.add(R_BROWSER_KEY, "high", src, m.start(), "a server-only client or key is used in browser code")
        for pos, kind, head in _secrets(src.raw or text):  # a key in a comment is as public as one in the code
            out.add(R_BROWSER_KEY, "critical", src, pos, f"{kind} written into browser code",
                    evidence=f"{kind} starting {head}…")


ENV_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.]*)[ \t]*=[ \t]*(.*)$", re.M)  # a value never spans lines
SECRET_PART = re.compile(r"(?i)^(?:\w*(?:api|secret|access|auth|private|client|master|signing|encryption|app|service|"
                         r"license|webhook|session)key|keys?|\w*secrets?|\w*tokens?|\w*passwords?|passwd|pwd|pass|dsn|"
                         r"private|credentials?)$")
FILLER = {"api", "key", "keys", "secret", "token", "password", "pass", "your", "my", "here", "the", "service", "server",
          "client", "id", "app", "value", "change", "me", "this", "goes"}
SELF_SECRET = re.compile(r"(?i)jwt|session|nextauth|auth_?secret|secret_?key|signing|encryption|cookie|salt|app_?key|"
                         r"csrf|hash|crypt")
TEST_VALUE = re.compile(r"(?i)^(?:sk|pk|rk)_test_|^test_|sandbox")


def _echoes_name(name: str, value: str) -> bool:
    """A placeholder that spells out the variable it fills: DISCORD_CLIENT_SECRET=discord-client-secret."""
    words = [w for w in re.split(r"[-_. ]+", value.lower()) if w]
    parts = {p.lower() for p in re.split(r"[_.\-]+", name) if p}
    return bool(words) and all(w.isalpha() for w in words) and set(words) <= parts | FILLER


def _secretish(name: str) -> bool:
    """A variable name that holds a secret, judged by its parts (SPORTS_API_HOCKEY_BASE is not a key)."""
    if re.search(r"(?i)database_?url|db_?url|connection_?string", name):
        return True
    return any(SECRET_PART.match(p) for p in re.split(r"[_.\-]+", name) if p)


_BY_NAME_ONLY = ("secret",)


def _env_secret(name: str, value: str, example: bool = False) -> str:
    """The kind of secret a NAME=value line holds, or "". In a file meant to be shared (example=True) only a key in a
    provider's own format counts: generated sample values are what such files are for."""
    value = value.strip().strip("'\"")
    if not value or "${" in value or value.startswith("$") or re.fullmatch(r"[\w.+-]{1,60}@[\w-]{1,60}(?:\.[\w-]{1,40}){1,4}", value):
        return ""
    if PUBLIC_ENV.match(name) or PUBLIC_OK.search(name) and not re.match(r"\w[\w+.-]*://[^/\s:@]*:[^@\s]+@", value):
        return ""  # meant for the browser: PAH-W004 judges what a public variable holds
    jwt = JWT.fullmatch(value)
    if jwt:
        return "Supabase service-role key" if _service_role(jwt.group(1)) else ""
    found = _secrets(value)
    if found:
        return found[0][1]
    url = re.match(r"\w+://[^:/\s]+:([^@\s]+)@([^/\s:]+)", value)
    if url:
        pw, host = url.groups()
        if not PLACEHOLDER.search(pw) and pw.lower() not in ("password", "pass", "postgres", "root", "secret", "admin") \
                and host not in ("localhost", "127.0.0.1", "db", "postgres", "mysql"):
            return "database password"
        return ""
    if not _secretish(name) or PLACEHOLDER.search(value) or _echoes_name(name, value):
        return ""
    if example:
        # a sample signing secret is what an example file is for; a third-party key that looks real may be someone's
        if SELF_SECRET.search(name) or TEST_VALUE.search(value) or len(value) < 20 or _entropy(value) < 3.5 or \
                re.fullmatch(r"[a-z]+(?:[-_ ][a-z]+)+", value):  # email-server-password describes, it is no key
            return ""
        return "possible key"
    if len(value) >= 16 and _entropy(value) >= 3.3:
        return "secret"
    return ""


def _git_state(project: Project, rel: str) -> str:
    """tracked, untracked (not ignored), ignored, or none (no git): where a file stands."""
    git = project.git
    if git is None:
        return "ignored" if project.ignored(rel) else "none"
    if rel in git["tracked"]:
        return "tracked"
    if rel in git["untracked"]:
        return "untracked"
    return "ignored"


def _secret_files(project: Project, out: Out) -> None:
    for rel, src in project.srcs.items():
        name = posixpath.basename(rel)
        if src.lang == "env":
            example = bool(ENV_EXAMPLE.search(name))
            found = [(m.start(), _env_secret(m.group(1), m.group(2), example)) for m in ENV_LINE.finditer(src.text)]
            found = [(pos, kind) for pos, kind in found if kind]
            state = _git_state(project, rel)
            if example:
                for pos, kind in found:
                    if kind == "possible key":
                        out.add(R_SECRET, "medium", src, pos, f"{name} is meant to be shared, but this value looks "
                                                              "like a real key, not a sample", evidence=f"{kind} in {name}")
                    else:
                        out.add(R_SECRET, "high", src, pos, f"{name} is meant to be shared, but holds a real {kind}",
                                evidence=f"{kind} in {name}")
                continue
            if re.search(r"(?i)\.(?:test|testing|ci|e2e)$", name):  # made up for the tests, unless it has the form of a provider's own key
                found = [(pos, kind) for pos, kind in found if kind not in _BY_NAME_ONLY and "private key" not in kind]
            if state == "tracked":
                if found:
                    out.add(R_SECRET, "high", src, found[0][0], f"{rel} is committed to git with {len(found)} "
                                                                f"secret(s) in it", evidence=f"{found[0][1]} in {name}")
                else:
                    out.add(R_SECRET, "low", src, -1, f"{rel} is committed to git; keep .env files out of it",
                            evidence=name)
            elif found and state in ("untracked", "none"):
                where = "is not in .gitignore" if state == "none" else "is not ignored by git"
                out.add(R_SECRET, "medium", src, found[0][0], f"{rel} {where}: the next `git add .` commits its "
                                                              f"{len(found)} secret(s)", evidence=f"{found[0][1]} in {name}")
            continue
        if src.client or src.lang not in ("js", "py", "tmpl", "other", "sql", "rules") or name.lower() in LOCKFILES:
            continue
        state = _git_state(project, rel)
        if state == "ignored":
            continue
        for pos, kind, head in _secrets(src.raw or src.text):
            out.add(R_SECRET, "medium" if state == "untracked" else "high", src, pos,
                    f"{kind} written into the code" + (" (not yet committed)" if state == "untracked" else ""),
                    evidence=f"{kind} starting {head}…")
    git = project.git
    if git:
        for rel in sorted(git.get("history", ())):
            name = posixpath.basename(rel)
            if ENV_NAME.match(name) and not ENV_EXAMPLE.search(name) and rel not in git["tracked"]:
                stub = project.srcs.get(rel) or Src(rel, "", "env", test=_is_test(rel))
                out.add(R_SECRET, "high", stub, -1, f"{rel} was committed in the past and is still in git history; "
                                                    "rotate every key it held", evidence=f"{rel} in history")


# ------------------------------------------------------------------------------------------------ 5. prompt injection

LLM_CALL = re.compile(r"chat\.completions\.create|responses\.create|messages\.create|\bgenerateText\s*\(|"
                      r"\bstreamText\s*\(|\bgenerateObject\s*\(|ChatOpenAI|ChatAnthropic|ChatGoogleGenerativeAI|"
                      r"generate_content|generateContent|\bcompletion\s*\(|litellm|createChatCompletion|\.invoke\s*\(|"
                      r"ollama\.chat")
OUT_JS = re.compile(r"(?:const|let|var)\s+(\{[^{};]{0,200}\}|[\w$]+)\s*=\s*[^;\n]{0,200}?(?:choices\s*\[\s*0\s*\]\s*\."
                    r"\s*message\s*\??\.\s*content|\.content\s*\[\s*0\s*\]\s*\??\.\s*text|\.output_text\b|"
                    r"\bgenerateText\s*\(|\bgenerateObject\s*\(|\bcompletion\.content\b)")
OUT_PY = re.compile(r"^[ \t]*(\w+)\s*=\s*[^\n]{0,200}?(?:choices\s*\[\s*0\s*\]\s*\.\s*message\s*\.\s*content|"
                    r"\.content\s*\[\s*0\s*\]\s*\.\s*text|\.output_text\b|\bresponse\.text\b)", re.M)
SINK_JS = re.compile(r"(?<![\w$.])(?:eval|Function|execSync|exec|spawnSync|spawn|execFile|execFileSync)\s*\(|"
                     r"\bnew\s+Function\s*\(|\bvm\.run\w*\s*\(|\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|"
                     r"\$executeRawUnsafe)\s*\(|\.innerHTML\s*=(?!=)|\bdocument\.write\s*\(")
SINK_PY = re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(|"
                     r"\.execute(?:script)?\s*\(|\b(?:Markup|mark_safe|render_template_string)\s*\(")
SYS_JS = re.compile(r"role\s*:\s*['\"]system['\"]\s*,\s*content\s*:|\bsystem\s*:|\bsystem_?[pP]rompt\s*[:=](?!=)|"
                    r"\binstructions\s*:|(?<=[,{]\s)system(?=\s?[,}])")
SYS_PY = re.compile(r"['\"]role['\"]\s*:\s*['\"]system['\"]\s*,\s*['\"]content['\"]\s*:|\bsystem(?:_prompt|_message)?\s*"
                    r"=(?!=)|\binstructions\s*=(?!=)")
TOOLS = re.compile(r"\btools\s*[:=]|@tool\b|\btool\s*\(\s*\{|function_declarations|\bfunctions\s*:")
SHELL = re.compile(r"child_process|\bexecSync\s*\(|(?<![\w$.])exec\s*\(|\bspawn\s*\(|\bsubprocess\.|\bos\.system\s*\(")


POWER_TOOLS = re.compile(r"SQLDatabaseToolkit|create_sql_agent|QuerySQLData[bB]ase\w*Tool|PythonREPL\w*|"
                         r"PythonAstREPLTool|ShellTool|BashProcess|TerminalTool|create_pandas_dataframe_agent|"
                         r"create_csv_agent|PythonInterpreterTool|\bcode_interpreter\b")
AGENT = re.compile(r"create_react_agent|AgentExecutor|initialize_agent|\bcreate_\w*agent\s*\(|\bStateGraph\b|"
                   r"\.bind_tools\s*\(|\bAgent\s*\(")


def _prompt_file(src: Src, out: Out) -> None:
    text = src.text
    if src.lang not in ("js", "py"):
        return
    power = POWER_TOOLS.search(text)
    if power and (AGENT.search(text) or LLM_CALL.search(text)):
        out.add(R_PROMPT, "medium", src, power.start(), "the model is given a tool that runs SQL, code or shell "
                                                        "commands with the app's own access: a prompt injection in a "
                                                        "message or a document it reads runs them")
    if not LLM_CALL.search(text):
        return
    py = src.lang == "py"
    names = set()
    for m in (OUT_PY if py else OUT_JS).finditer(text):
        names.update(_lhs_names(m.group(1)))
    direct = re.compile(r"choices\s*\[\s*0\s*\]|\.content\s*\[\s*0\s*\]\s*\.\s*text|\.output_text\b")
    rx = _name_rx(names)
    for m in (SINK_PY if py else SINK_JS).finditer(text):
        if text[m.end() - 1] == "(":
            arg = _call_args(text, m.end() - 1, py)
        else:
            arg = _value_after(text, m.end(), py)
        first = re.split(r",(?![^(\[{]*[)\]}])", arg)[0] if "query" in m.group(0) or "execute" in m.group(0) else arg
        if direct.search(first) or (rx and rx.search(first)):
            out.add(R_PROMPT, "high", src, m.start(), "the model's answer is run as code, SQL or HTML; a prompt "
                                                      "injection decides what runs")
    if TOOLS.search(text) and SHELL.search(text):
        m = SHELL.search(text)
        out.add(R_PROMPT, "low", src, m.start(), "the model can call tools in a file that also runs shell commands: "
                                                 "if users can talk to it, an injected prompt can reach them")


_STRINGS_PY = re.compile(r"\s{0,40}\(?(?:\s{0,80}[rRfFbBuU]{0,2}(?:\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')){1,80}")


def _built_from(value: str, h: Handler, helpers) -> bool:
    """persona(String(req.body.style)), whose function writes what it is given into the text it returns."""
    m = re.match(r"\s*(?:await\s+)?((?:[\w$]{1,60}\.){0,3}[\w$]{1,80})\s*\(", value)
    found = helpers.by_name(m.group(1), h.src.text) if m and helpers is not None else []
    if not found:
        return False
    from .reach import _entries

    args = _split_args(_call_args(value, m.end() - 1, h.src.lang == "py"))
    for f in found:
        inside = f.src.text[f.start:f.end]
        for name, at, key in f.params:
            said = next((a.partition("=")[2] for a in args if re.match(rf"\s*{re.escape(name)}\s*=(?!=)", a)), args[at] if at < len(args) else "")
            if key and said.lstrip().startswith("{"):
                said = " , ".join(_entries(said.lstrip(), (key,)))
            n = re.escape(name)
            if name and h.taint.touches(said) and re.search(rf"\{{\s?(?:[\w$.]{{1,40}}\()?{n}\b(?!\s*[:,}}]\s*[\w$]+\s*[:,}}])[^{{}}\n]{{0,80}}\}}[^\n]*[`'\"]|['\"`]\s*\+\s*{n}\b|\+\s*{n}\s*\+", inside):
                return True
    return False


def _prompt_handler(h: Handler, out: Out, helpers=None) -> None:
    text, t = h.src.text, h.taint
    if not _says(LLM_CALL, text):
        return
    py = h.src.lang == "py"
    for m in (SYS_PY if py else SYS_JS).finditer(h.body):
        value = _value_after(text, h.start + m.end(), py) if m.group() != "system" else "system"
        if re.fullmatch(r"[\w$]{1,80}", value.strip()):  # const prompt = `You help ${name}`; … content: prompt
            value = next((v for name, v in assigns(h.body, not py) if name.strip() == value.strip() and (v.lstrip()[:1] in ("`", "[") or re.match(r"\s{0,99}\(?\s{0,99}[rR]?[fF]['\"]|\s{0,99}(?:await\s{1,20})?[\w$.]{1,120}\s{0,20}\(", v))), value).strip()
        if py and (told := _STRINGS_PY.match(text, h.start + m.end())) and re.search(r"(?<!\w)[rR]?[fF]['\"]", told.group()):
            parts = _interpolations(told.group())  # f"…" f"…", over several lines
        elif value.startswith("`") or re.match(r"\(?\s*[rR]?[fF]['\"]", value):
            parts = _interpolations(re.sub(r"^[rR]?[fF]", "", value))
        elif value.startswith("[") and re.match(r"\s*(?:\.filter\([^()\n]{0,40}\)\s*)?\.join\(", value[_close(value, 0):]):  # ["You help.", `Style: ${style}`].join("\n")
            parts = [p for part in _top_level("{" + value[1:_close(value, 0) - 1] + "}") for p in (_interpolations(part) if part.startswith("`") else [] if part[:1] in "'\"" else [part])]
        else:
            parts = re.split(r"\+|\.format\(|%", value)[1:]
        if any(t.touches(p) for p in parts) or not parts and _built_from(value, h, helpers):
            out.add(R_PROMPT, "medium", h.src, h.start + m.start(), "text from the request is written into the system "
                                                                    "prompt, where it can rewrite the rules")
            return


# ------------------------------------------------------------------------------------------------ 6. mass assignment

CREATE_JS = re.compile(r"\.\s*(create|createMany|insert|insertOne|insertMany|update|updateOne|updateMany|upsert|"
                       r"findByIdAndUpdate|findOneAndUpdate|build|merge|assign|setCustomUserClaims|updateUserById|updateUserMetadata|"
                       r"set(?=\s{0,9}\(\s{0,99}(?:\{|[\w$.]{1,80}\s{0,9}(?:\)|,\s{0,9}\{\s{0,9}merge\b)))|(?<=db\.)patch|(?<=db\.)replace)\s*\(|\bnew\s+([A-Z][\w$]*)\s*\(")
USER_MODEL = re.compile(r"(?i)user|account|profile|member|customer|admin|sign_?up|register|auth|team|org|subscription|"
                        r"order|payment|wallet|credit|plan|tenant")
PRIV_FIELD = re.compile(r"\b(role|roles|is_?admin|isAdmin|admin|is_staff|is_superuser|isSuperuser|permissions?|plan|tier|"
                        r"credits|balance|is_?verified|isVerified|email_?verified|emailVerified|is_?pro|isPro|"
                        r"is_?premium|isPremium|subscription_?status|subscriptionStatus)\s*[:=](?![=>])\s*")
NOT_MODEL = re.compile(r"^(?:Response|NextResponse|Request|Headers|URL|URLSearchParams|Date|Map|Set|WeakMap|WeakSet|Promise|"
                       r"Blob|File|FormData|TextEncoder|TextDecoder|Buffer|RegExp|Array|Object|Image|Audio|Worker|"
                       r"WebSocket|EventSource|AbortController|OpenAI|Anthropic|Stripe|Resend|Redis|Pool|Client|"
                       r"PrismaClient|Hono|Router|Proxy|Function)$|(?:Error|Exception|Response|Stream|Event|Client|"
                       r"Controller|Encoder|Decoder|Array|Observer|Builder|Parser|Formatter)$")
ADMIN_CHECK = re.compile(r"\b(?:is(?:Super|Platform|System|Site)?Admin(?:User)?|is_(?:super_?|platform_|system_|site_)?admin(?:_user)?|requireAdmin|admin_required|IsAdminUser|is_staff|is_superuser|hasRole|"
                         r"has_role|requireRole|checkRole)\b|role\s*(?:!==?|===?|==|!=)\s*['\"](?:\w{0,20}admin|owner|manager|moderator|staff)|['\"](?:admin|owner)['\"]\s*"
                         r"(?:!==?|===?|==|!=)|roles?\.includes\(\s*['\"]admin|"
                         r"\.eq\(\s*['\"]role['\"]\s*,\s*['\"]\w*admin\w*['\"]|"  # a user_roles lookup for the admin role
                         r"!\s*[\w$.]+\.(?:admin|isAdmin|is_admin)\b")


_LESS = re.compile(r"\s{0,99}(?:\{\s*(?:decrement|divide)\b|-\s*[\w$(]|(?:sql|raw|literal)\b[^,]{0,80}\s-\s)")
_MORE = re.compile(r"\s{0,99}\{\s*(?:increment|multiply)\b")
_TAKEN = re.compile(r"\bdecrement\b|\$inc\s*:\s*\{[^{}]{0,200}:\s*-|-=|\$\{[^{}]{1,80}\}\s-\s\$\{|\.(?:balance|credits|points|coins)\s*-\s")


# createHmac("sha256", key).update(req.body), crypto.createHash(…).update(body): nothing is saved
_NO_RECORD = re.compile(r"\b(?:createHmac|createHash|createSign|createVerify|createCipheriv|createDecipheriv|Hmac|Hash|CryptoHasher|hasher|hmac|hash|digest|mac|verifier|signer|cipher)\s?(?:\([^()\n]{0,100}(?:\([^()\n]{0,60}\)[^()\n]{0,40})?\))?\s{0,20}$")
# pick(req.body, ["name", "size"]), _.pick(req.body, "name"): only the fields that are written there. omit() lets every other through.
_CHOSEN = re.compile(r"\b(?:(?:_|lodash|R|ramda|fp)\s?\.\s?)?(?:pick|only|pluck|allow|permit|choose|whitelist|allowlist|allowed\w{0,10}|only\w{1,20}|pick\w{1,20})\(\s{0,20}(?:[\w$.]{1,60}\s{0,9},\s{0,20}(?:\[[^\]{}]{0,600}\]|['\"][^\n()]{0,300})|(?:\[[^\]{}]{0,600}\])\s{0,9},\s{0,20}[\w$.]{1,60})\s{0,20},?\s{0,20}\)")


def _still_there(project: Project, found: list[Finding]) -> list[Finding]:
    """Without what a line of SQL did that a later migration has written anew: only the last version of a function is in the database."""
    if not any(f.path.endswith(".sql") for f in found if f.rule == R_MASS):
        return found
    sql = [s for s in project.srcs.values() if s.lang == "sql"]
    order = [(s.rel, _sql_code(s.text)) for s in sorted((s for s in sql if not MIGRATION_DIR.search(s.rel)), key=lambda s: s.rel) + sorted((s for s in sql if MIGRATION_DIR.search(s.rel)), key=lambda s: (posixpath.basename(s.rel), s.rel))]

    def at(f: Finding) -> int:
        text, pos = project.srcs[f.path].text, 0
        for _ in range(max(0, f.line - 1)):
            pos = text.find("\n", pos) + 1
        return pos

    return [f for f in found if not (f.rule == R_MASS and f.path in project.srcs and f.path.endswith(".sql") and elsewhere.replaced_later(f.path, at(f), order))]


# A mail program runs no script, and a page that a script of the project writes is opened by who started it.
_IN_A_MAIL = re.compile(r"(?i)(?:^|/)[\w-]{0,60}mails?/|(?:^|/)newsletters?/|email[\w.-]{0,80}\.(?:tsx|jsx|html|hbs|ejs|j2|njk|mjml)$|[a-z]Email\.[jt]sx$")


def _where_it_shows(found: list[Finding]) -> list[Finding]:
    out = []
    for f in found:
        if f.rule == R_XSS and rank(f.severity) > rank("low"):
            if _IN_A_MAIL.search(f.path):
                f = dataclasses.replace(f, severity="low", message=f.message + " (in a mail, where no script runs: it can still show a false link)")
            elif elsewhere.never_served(f.path):
                f = dataclasses.replace(f, severity="low", message=f.message + " (in a script of the project that no visitor reaches)")
        out.append(f)
    return out


def _what_is_chosen(m: re.Match) -> str:
    role = next((f for f in re.findall(r"['\"](\w{2,40})['\"]", m.group()) if PRIV_FIELD.match(f + ":")), "")
    return f"{{ {role}: req.body.{role} }}" if role else "chosen"


def _what_is_set(name: str, args: str) -> str:
    """What a call writes, without the part that says which record: { userId, balance: { gte: amount } } sets nothing."""
    parts = _split_args(args)
    if name in ("updateOne", "updateMany", "findOneAndUpdate", "findByIdAndUpdate") and len(parts) > 1:
        args = ",".join(parts[1:])
    for _ in range(5):
        m = re.search(r"\bwhere\s*:\s*(?=\{)", args)
        if not m:
            break
        args = args[:m.start()] + args[_close(args, m.end()):]
    return args


def _mass_handler(h: Handler, out: Out, project: Project | None = None) -> None:
    text, body, t = h.src.text, h.body, h.taint
    if ADMIN_CHECK.search(body + h.guards) or (project is not None and (project.role_call(body + h.guards) or project.role_passed(h.guards))) or \
            _signed_webhook(h):
        return
    if h.src.lang == "js":
        whole = [r"(?:req|request|ctx\.request)\.body"] + [re.escape(n) for n in t.raw]
        whole_rx = re.compile(r"(?<![\w$.])(?:" + "|".join(whole) + r")(?![\w$]|\s*[.\[(?])")
        for m in CREATE_JS.finditer(body):
            if m.group(2) and NOT_MODEL.search(m.group(2)):
                continue
            if _NO_RECORD.search(body, max(0, m.start() - 160), m.start()):
                continue
            args = _CHOSEN.sub(_what_is_chosen, _code_only(_call_args(text, h.start + m.end() - 1)))
            if whole_rx.search(args):
                window = body[max(0, m.start() - 60):m.start() + 20] + " " + h.path + " " + h.src.rel
                sev = "high" if USER_MODEL.search(window) else "medium"
                out.add(R_MASS, sev, h.src, h.start + m.start(), "the whole request body is saved, so the client "
                                                                 "chooses every field, role and plan included")
                return
            args = _what_is_set(m.group(1) or "", args)
            for f in PRIV_FIELD.finditer(args):
                value = _value_after(args, f.end())
                if _LESS.match(value) or (_MORE.match(value) or re.search(r"\$inc\s*:\s*\{[^{}]*$", args[:f.start()])) and _TAKEN.search(body):
                    continue  # credits spent, or passed on from an account that has them
                if t.flows(value):
                    out.add(R_MASS, "high", h.src, h.start + m.start(), f"{f.group(1)} is set from the request")
                    return
            for name in t.names:
                if PRIV_FIELD.match(name + ":") and re.search(rf"(?<![\w$.:]){re.escape(name)}\s*[,}}]", args):
                    out.add(R_MASS, "high", h.src, h.start + m.start(), f"{name} is set from the request")
                    return
    else:
        for m in re.finditer(r"\b([A-Z]\w*|\w+\.objects\.(?:create|update_or_create|get_or_create)|\.update)\s*\(\s*"
                             r"\*\*\s*([\w.]+(?:\(\s*\))?)", body):
            arg = m.group(2)
            if PY_SOURCE.search(arg) or arg.split("(")[0] in t.raw or arg in t.names:
                window = m.group(1) + " " + h.path + " " + h.src.rel
                out.add(R_MASS, "high" if USER_MODEL.search(window) else "medium", h.src, h.start + m.start(),
                        "the whole request is unpacked into the model, so the client chooses every field")
                return
        for m in itertools.islice(_EVERY_KEY.finditer(body), 50):
            key, held = re.escape(m.group(2)), (m.group(3) or m.group(4))
            block = _block(body, m)
            if not re.search(rf"\bsetattr\(\s*[^,\n]{{1,80}},\s*{key}\s*,", block) or re.search(rf"\b{key}\s+(?:not\s+)?in\b|\b{key}\s*[!=]=", block):
                continue
            given = next((v for name, v in assigns(body, False) if name == held.split(".")[0].split("(")[0]), "")
            if re.search(r"\b(?:model_dump|dict)\(|validated_data|cleaned_data", given + held):
                continue  # a schema said which fields there are
            if PY_SOURCE.search(held) or held.split(".")[0] in t.names:
                out.add(R_MASS, "high", h.src, h.start + m.start(), "every key in the request is copied onto the record")
                return
        for f in PRIV_FIELD.finditer(body):
            if body[f.start() - 1:f.start()] in ("[", "'", '"', "."):
                continue
            if not body[body.rfind("\n", 0, f.start()) + 1:f.start()].strip() and "=" in f.group() and not _open_bracket(body, f.start()):
                continue  # plan = quote(body.team) names a local value
            value = _value_after(body, f.end(), py=True)
            if t.flows(value):
                out.add(R_MASS, "high", h.src, h.start + f.start(), f"{f.group(1)} is set from the request")
                return


_EVERY_KEY = re.compile(r"(?m)^([ \t]*)for[ \t]+(\w+)[ \t]*(?:,[ \t]*\w+[ \t]+in[ \t]+([\w.]+(?:\([^()\n]{0,80}\))?)\.items\(\)|in[ \t]+([\w.]+)(?:\.keys\(\))?)[ \t]*:[^\n]*\n")


def _block(body: str, m: re.Match) -> str:
    """The lines a Python loop repeats."""
    out = []
    for line in body[m.end():m.end() + 1500].split("\n"):
        if line.strip() and len(line) - len(line.lstrip()) <= len(m.group(1)):
            break
        out.append(line)
    return "\n".join(out)


def _open_bracket(body: str, at: int) -> bool:
    """Whether a name that begins a line stands inside a call's brackets."""
    before = _code_only(body[max(0, at - 1500):at])
    before = before[before.rfind("):\n") + 1:]
    return before.count("(") > before.count(")") or before.count("{") > before.count("}")


def _mass_file(src: Src, out: Out) -> None:
    text = src.text
    for m in re.finditer(r"\buser_metadata\s*\??\.\s*(?:role|is_?admin|isAdmin|admin|plan|tier|is_?pro|isPro|"
                         r"subscription\w*)\b|raw_user_meta_data\s*->>?\s*'(?:role|is_admin|admin|plan|tier)'|"
                         r"auth\.jwt\(\)\s*->\s*'user_metadata'", text):
        out.add(R_MASS, "high", src, m.start(), "the role or plan is read from Supabase user_metadata, which every user "
                                                "can change for themselves")
    if src.lang == "py":
        for m in re.finditer(r"\bfields\s*=\s*['\"]__all__['\"]", text):
            classes = re.findall(r"(?m)^class\s+\w+\s*\(([^()\n]{0,200})\)", text[max(0, m.start() - 20_000):m.start()])
            if classes and re.search(r"\b\w*(?:ModelAdmin|TabularInline|StackedInline)\b", classes[-1]):
                continue  # Django's own admin pages, which only staff open
            model = re.findall(r"\bmodel\s*=\s*([\w.()]+)", text[max(0, m.start() - 600):m.start()])
            name = model[-1] if model else ""
            sev = "high" if re.search(r"(?i)user|account|profile|member|customer", name) else "medium"
            out.add(R_MASS, sev, src, m.start(), f"a form or serializer{' for ' + name if name else ''} accepts every "
                                                 "field of the model from the client")


# ------------------------------------------------------------------------------------------------ 7. price

PAYMENT = re.compile(r"(?i)stripe|paypal|checkout|payment|razorpay|lemonsqueezy|paddle|braintree|mollie|polar|charge|"
                     r"cart|invoice|order(?!_?by\b|ing\b)")
PRICE_KEY = re.compile(r"\b(unit_amount|unitAmount|amount|price|total|subtotal|amount_total|amountTotal|unitPrice|"
                       r"unit_price|cost|grand_?total|grandTotal|amount_cents|amountCents|price_cents|priceCents)"
                       r"\s*[:=](?![=>])\s*")
QTY_TOKEN = re.compile(r"(?<![\w$.\[\]'\"])[\w$.\[\]'\"]*\b(?:quantity|qty|units|seats|tickets|nights)\b[\]'\"]*")


_ID_OF_PRICE = r"[\w$.?!\[\]'\"]{0,120}(?:[pP]rice_?I[dD]|\bprice_id|\.id)"
_STRIPES = re.compile(r"[(,]\s*(?:\{[^{}]{0,200}\}|[\w$]{1,60})\s*:\s*(?:readonly\s+)?Stripe\.[A-Z]\w+")
_PRICE_ID = re.compile(rf"(?<=[^?;{{}}])\?\s{{0,40}}{_ID_OF_PRICE}\s{{0,40}}:\s{{0,40}}{_ID_OF_PRICE}\s{{0,40}}[,;)}}]{{0,9}}\s{{0,40}}$|"
                       r"(?:[pP]rice_?I[dD]|\bprice_id|\.id)\s{0,40}[,;)}]{0,9}\s{0,40}$|(?:[pP]rice_?I[dD]|\.id)\s{0,40}:\s{0,40}[\w$.?]{0,80}(?:[pP]rice_?I[dD]|\.id)\s{0,40},?\s{0,40}$")


def _price(h: Handler, out: Out) -> None:
    from .appshapes import made_by_the_server

    if not _says(PAYMENT, h.src.text) or _signed_webhook(h):
        return
    body = h.body
    py = h.src.lang == "py"

    def drop(name: str, value: str) -> str:
        # how many is the customer's to say; `total = product.price * quantity` is still the server's price
        return "0" if QTY.fullmatch(name.strip()) else QTY_TOKEN.sub("0", value)

    t = (_py_taint if py else _js_taint)(body, tuple(p for p in h.params if not QTY.fullmatch(p)), drop)
    for m in PRICE_KEY.finditer(body):
        if body[m.start() - 1:m.start()] in (".", "'", '"', "[") or (py and body[m.end() - 2:m.end()] == "=="):
            continue
        value = _value_after(body, m.end(), py)
        if _STRIPES.search(h.src.text[max(0, h.start - 400):h.start]) and not t.source(value):
            continue  # what Stripe says a subscription or an invoice costs
        if not py and re.search(r"\binvoices?\.(?:list|data)\b|\bsubscriptions\.list\b", body) and re.match(r"\s*(?:invoice|subscription|charge|inv|sub)\??\.", value):
            continue
        if m.group(1) == "price" and _PRICE_ID.search(value if py else elsewhere._whole(body, m.end())) or m.group(1).lower() in ("total", "subtotal", "cost") and not PAYMENT.search(f"{h.path} {h.src.rel} {body}"):
            continue  # price: priceId names one of the shop's own prices, and not every sum is of money
        if not t.flows(QTY_TOKEN.sub("0", value)) or made_by_the_server(body, value, t, not py):
            continue
        key = m.group(1)
        sev = "high" if key != "amount" or re.search(r"(?i)price|total|cost", value) else "medium"
        out.add(R_PRICE, sev, h.src, h.start + m.start(), f"{key} comes from the request: the client sets what it pays")
        return


# ------------------------------------------------------------------------------------------------ 8. payment proof

VERIFY = re.compile(r"(?i)\bverify\s*\(\s*[\w$.]+\s*,\s*[\w$.]*sig|\bverify\w*(?:notification|payload|request|sender|origin|secret)\w*\s*\(|\b(?:timingSafe|safe|secure|constantTime)(?:Compare|Equals?)\s*\(|"
                    r"\bisIp\w*Range\s*\(|(?:[!=]==?)\s*[\w$.]*client_?state\b|\bclient_?state\s*[!=]==?|constructEvent(?:Async)?\s*\(|construct_event\s*\(|\bverify_?header\b|\bwebhooks?\.(?:verify|"
                    r"unwrap|constructEvent)\b|\bWebhook\s*\(|\bwh\.verify\s*\(|\bsvix\b|createHmac\s*\(|"
                    r"\bhmac\.(?:new|compare_digest)\b|timingSafeEqual\s*\(|compare_digest\s*\(|verify_?(?:webhook|"
                    r"signature)\w*\s*\(|validate_?(?:webhook|signature)\w*\s*\(|\bisValidSignature\b|\bunwrap\s*\(|"
                    r"verify-webhook-signature|standardwebhooks|validateEvent\s*\(|verifyPaddle\w*|"
                    r"\bwebhook\.verify\s*\(|\bverify\w*(?:signature|webhook|hmac)\w*\s*\(|"
                    r"\bsubtle\.(?:verify|sign)\s*\(")
WEBHOOK_WHERE = re.compile(r"(?i)webhook|\bipn\b|[-_/]ipn|callback")
PAY_TABLE = re.compile(r"(?i)pay|order|subscri|invoice|purchase|transaction|billing|checkout|charge|donation|credit|"
                       r"wallet|plan|premium|licen[sc]e|entitlement")
REQUEST_TABLE = re.compile(r"(?i)request|application|pending|approval|inquir")
WRITE_TABLE = re.compile(r"\.from\(\s*['\"`]([\w.-]+)['\"`]\s*\)|\b(?:collection|doc)\(\s*[\w$.]+\s*,\s*['\"`]([\w-]+)")
FULFIL = re.compile(r"(?i)paid|status|subscri|credits?|plan|premium|is_?pro|fulfil|order|license|access|balance|upgrade")
PAID_SET = re.compile(r"\b(?:paid|isPaid|is_paid|payment_?status|paymentStatus|status)\s*[:=](?![=>])\s*(?:true|True|"
                      r"['\"](?:paid|active|complete|completed|succeeded|success|pro|premium)['\"])|\b(?:is_?pro|isPro|"
                      r"premium|is_?premium|isPremium|plan|tier|credits|subscription(?:_?status|Status)?|hasPaid|"
                      r"has_paid|unlocked|isSubscribed|is_subscribed)\s*[:=](?![=>])\s*[^,}\n;=]")
PROVIDER_CHECK = re.compile(r"(?i)sessions\.retrieve|Session\.retrieve|paymentIntents\.retrieve|PaymentIntent\.retrieve|"
                            r"orders\.get|\.capture\s*\(|\bretrieve\s*\(|verifyPayment|verify_payment|getCheckout|"
                            r"checkouts\.get")
SUCCESS_PATH = re.compile(r"(?i)success|thank|callback|return|complete|confirm|paid|payment-done|verify-payment")
CLIENT_WRITE = re.compile(r"\.(?:update|upsert|insert)\s*\(|\b(?:setDoc|updateDoc|addDoc)\s*\(")


# These calls exist for webhooks alone, so they say what the handler is whatever its path is called.
WEBHOOK_CHECK = re.compile(r"\bconstructEvent(?:Async)?\s*\(|\bconstruct_event\s*\(|\bnew\s+Webhook\s*\(|\bWebhook\s*\([^()\n]{1,200}\)\.verify\s*\(|\bwebhooks\.(?:verify|unwrap)\s*\(|\bverify_?[wW]ebhook\w*\s*\(")


_CHECKS_SENDER = re.compile(r"(?i)\b(?:verify|check|validate|require|assert|ensure)_?(?:\w{0,20}_?)(?:signature|webhook|hmac)\w{0,20}\b")


def _signed_webhook(h: Handler) -> bool:
    """A webhook whose sender's signature is checked: what it carries comes from the provider, not a visitor."""
    one: Handler | None = h
    while one is not None:
        if WEBHOOK_CHECK.search(one.body) or _CHECKS_SENDER.search(one.guards) or WEBHOOK_WHERE.search((one.path or "") + " " + one.src.rel) and _says(VERIFY, one.src.text):
            return True
        one = one.outer
    return False


_ANSWERS = re.compile(r"\b(?:res|response|reply|ctx|c)\s*\.\s*(?:status|json|send|end|writeHead|sendStatus|code|body|text)\b|\bnew\s+(?:Next)?Response\s*\(|\b(?:Next)?Response\.json\s*\(|\bcreateServer\s*\(|\bexport\s+(?:default\s+)?(?:async\s+)?function\s+(?:POST|handler)\b|\bstatusCode\s*:|\bexport\s+const\s+(?:POST|handler)\b|@Post\b|\bdefineEventHandler\b|\bonRequest\b|\b[Rr]outer\b")


def _payment_handler(h: Handler, out: Out, helpers=None, others=()) -> None:
    if h.src.client or h.kind == "page" and not DB_ACCESS.search(h.body):
        return  # a page in the browser receives nothing; browser writes are _payment_client's
    where = (h.path or "") + " " + h.src.rel
    if re.search(r"(?i)webhook", where):
        named = re.search(r"(?i)webhook", h.path or "")
        from .handed import own_hooks, verified

        if h.method in ("DELETE", "PUT", "PATCH") or own_hooks(h) or verified(h, helpers, others) or elsewhere.asks_for_a_key(h.body) or elsewhere.for_machines(h.body + h.guards + elsewhere.stands_before(h.src)) or h.src.lang == "js" and elsewhere.callers_verify(h, helpers.project, VERIFY) or h.method == "GET" and not named or h.src.lang == "py" and re.search(r"\.webhooks\.\w+\(\s*$", h.src.text[max(0, h.start - 400):h.start].split("\n\n")[-1].split("\"")[0]):
            return
        if (not h.path or h.kind == "file") and h.src.lang == "js" and not _says(_ANSWERS, h.src.text):
            return  # the half that sends them: it takes a request to make and answers nobody
        sev = "high" if FULFIL.search(h.body) else "medium"
        out.add(R_PAYMENT, sev, h.src, h.start, f"{h.where} acts on webhook events without checking the provider's "
                                                "signature: anyone can post a fake \"paid\"")
        return
    if SUCCESS_PATH.search(where) and h.kind != "file" and not re.search(r"(?i)oauth|slack|consent", where) and not _says(PROVIDER_CHECK, h.src.text) and (m := elsewhere.set_paid(h.body, PAID_SET, h.src.lang != "js")):
        out.add(R_PAYMENT, "high", h.src, h.start + m.start(), f"{h.where} marks a purchase paid when the page is "
                                                               "opened, without asking the payment provider")


def _payment_client(src: Src, out: Out) -> None:
    if not src.client:
        return
    for m in CLIENT_WRITE.finditer(src.text):
        args = _call_args(src.text, m.end() - 1)
        tables = [t.group(1) or t.group(2) for t in WRITE_TABLE.finditer(src.text[max(0, m.start() - 300):m.start()])]
        table = tables[-1] if tables else ""
        if REQUEST_TABLE.search(table):
            continue  # a request waits for someone to approve it; it grants nothing
        for p in PAID_SET.finditer(args):
            bare = re.match(r"status\b", p.group(0)) and not re.search(r"paid|succeeded", p.group(0))
            if bare and not PAY_TABLE.search(table):
                continue  # the status of a match, a league or a game, not of a payment
            if ADMIN_PATH.search(src.rel):
                out.add(R_PAYMENT, "low", src, m.start(), "an admin page writes the paid or plan status from the "
                                                          "browser; make sure the database policies let only admins "
                                                          "make this write")
            else:
                out.add(R_PAYMENT, "high", src, m.start(), "browser code writes the paid or plan status itself; anyone "
                                                           "can run the same write from the console")
            break


# ------------------------------------------------------------------------------------------------ 9. races

REDEEM = re.compile(r"(?i)coupon|promo|voucher|redeem|redemption|gift_?card|referral|invite_?code|discount_?code|claim|"
                    r"reward|credits?|balance|withdraw|stock|inventory")
READ = re.compile(r"\.(?:findUnique|findFirst|findOne|findById|findByPk|maybeSingle|single|first|get_or_404|"
                  r"fetchone|scalar_one_or_none|one_or_none|first_or_none|scalar_one|scalar)\s*\(|\.objects\.get\s*\(|\.query\.get\s*\(|\.select\s*\(|\bSELECT\b")
USE_CHECK = re.compile(r"\bif\b[^\n]{0,160}\b(?:used|redeemed|claimed|uses|usage|remaining|times_used|timesUsed|"
                       r"max_?uses|maxUses|balance|stock|is_?used|isUsed|is_?redeemed|isRedeemed|redeemed_?at|"
                       r"redeemedAt|claimed_?at|claimedAt|available|limit)\b")
WRITE = re.compile(r"\.(?:update|updateOne|save|set|decrement|increment|upsert)\s*\(|\.save\(\)|\bUPDATE\s|[+-]=")
ATOMIC = re.compile(r"(?i)isolationLevel|serializable|FOR UPDATE|select_for_update|\block\b|Lock\s*\(|mutex|redlock|"
                    r"advisory|updateMany\s*\(|update\(\)\s*\.where|\.filter\([^)]*\)\s*\.update\(|ON CONFLICT|"
                    r"onConflict|@@?unique\b|\bunique\s*[(:=]|UniqueConstraint|IntegrityError|P2002|RETURNING|"
                    r"\.returning\(|\.rpc\s*\(|"
                    r"findOneAndUpdate\s*\(\s*\{[^}]*\$(?:lt|lte|gt|gte|ne|exists|eq)|\bcount\s*===?\s*0|rowCount|"
                    r"affectedRows|rowcount|\bchanges\b")


def _race(h: Handler, out: Out) -> None:
    from .appshapes import race

    if not _race_by_name(h, out):
        race(h, out)


def _race_by_name(h: Handler, out: Out) -> bool:
    body = h.body
    if not REDEEM.search(body + h.path) or ATOMIC.search(body) or _says(ATOMIC, h.src.text):
        return False
    r = READ.search(body)
    if not r:
        return False
    c = USE_CHECK.search(body, r.end())
    if not c or not WRITE.search(body, c.end()):
        return False
    out.add(R_RACE, "medium", h.src, h.start + r.start(), f"{h.where} reads, checks and then updates in separate "
                                                          "steps; parallel requests all pass the check")
    return True


# ------------------------------------------------------------------------------------------------ 10. quantity

QTY = re.compile(r"\b(quantity|qty|units|seats|tickets|nights)\b")
# A lower bound only: "stock >= quantity" caps an order but lets -1 through.
BOUND = re.compile(r"(?i)\b(?:quantity|qty|units|seats|tickets|nights)\w*['\"\]]*\s*(?:<\s*[01]\b|<=\s*0\b|>\s*0\b|>=\s*1\b)|"
                   r"\b[01]\s*(?:<=?|>=?)\s*[\w$.\[\]'\"]*\b(?:quantity|qty|units|seats|tickets|nights)\b|"
                   r"\.positive\(\)|\.min\(\s*[1-9]|\.gte?\(\s*[0-9]|"
                   r"nonnegative\(\)|isInt\(\s*\{\s*min|Math\.max\(\s*1|Math\.abs\(|PositiveInteger|"
                   r"PositiveSmallInteger|MinValueValidator|\bgt\s*=\s*0|\bge\s*=\s*1|conint\(|PositiveInt|@Min\(|"
                   r"@Positive|\bmin\s*:\s*1|minimum\s*:\s*1|\bclamp\s*\(")
ARITH_QTY = re.compile(r"\*\s*[\w$.\[\]'\"]*\b(?:quantity|qty)\b|\b(?:quantity|qty)\b['\"\]]*\s*\*")


@lru_cache(maxsize=64)
def _bounded(text: str) -> bool:
    """A lower bound for the quantity itself: `z.string().min(1)` for a street is none."""
    done = -1
    for m in itertools.islice(QTY_WORD.finditer(text), 400):
        if m.start() < done:
            continue
        start, done = text.rfind("\n", 0, m.start()) + 1, text.find("\n", m.end())
        done = len(text) if done < 0 else done
        line = text[max(start, m.start() - 2000):min(done, m.end() + 2000)]
        if BOUND.search(line):
            return True
        if re.search(r"[:=][^{]{0,60}\{[^{]{0,40}$", line) and BOUND.search(text[done:_close(text, text.rindex("{", 0, done), limit=2000)]):
            return True
        chain = re.compile(r"(?:[^\S\n]*\n\s*\.[^\n]{1,120}){1,6}").match(text, done)
        if chain and BOUND.search(chain.group()):
            return True
    return False


QTY_WORD = re.compile(r"quantity|qty|units|seats|tickets|nights", re.I)


def _quantity(h: Handler, out: Out) -> None:
    body, t = h.body, h.taint
    if _bounded(h.src.text):
        return
    if _signed_webhook(h):
        return  # Stripe says how many were bought
    for m in QTY.finditer(body):
        start = m.start()
        while start > 0 and (body[start - 1].isalnum() or body[start - 1] in "_$.[]'\""):
            start -= 1
        expr = body[start:m.end()]
        if not t.touches(expr):
            continue
        sev = "high" if ARITH_QTY.search(body) else "medium"
        out.add(R_QUANTITY, sev, h.src, h.start + m.start(), f"{m.group(1)} comes from the request and is never "
                                                             "checked for 0, negative or huge values")
        return


def _quantity_schema(src: Src, out: Out) -> None:
    text = src.text
    if re.search(r"(?i)config|settings", posixpath.basename(src.rel)):
        return  # the app's own configuration, not what a customer sends
    for m in re.finditer(r"\b(quantity|qty)\s*:\s*z\.(?:coerce\.)?number\(\)((?:\s*\.\s*\w+\([^()]*\))*)", text):
        if not re.search(r"positive|min|gte?\(|nonnegative", m.group(2)):
            out.add(R_QUANTITY, "medium", src, m.start(), f"the schema accepts any number for {m.group(1)}, "
                                                          "negative ones included")
    if src.lang == "py" and re.search(r"BaseModel|pydantic|models\.Model", text):
        for m in re.finditer(r"^[ \t]+(quantity|qty)\s*:\s*int\b([^\n]*)$", text, re.M):
            if not re.search(r"gt\s*=|ge\s*=|PositiveInt|conint", m.group(2)):
                out.add(R_QUANTITY, "medium", src, m.start(), f"{m.group(1)} accepts any integer, negative ones "
                                                              "included")
        for m in re.finditer(r"^[ \t]+(quantity|qty)\s*=\s*models\.(?:Integer|SmallInteger|BigInteger|Float|Decimal)"
                             r"Field\(([^)]*)\)", text, re.M):
            if "MinValueValidator" not in m.group(2):
                out.add(R_QUANTITY, "medium", src, m.start(), f"{m.group(1)} is stored with no lower bound")


# ------------------------------------------------------------------------------------------------ 11. login codes

CODE_PATH = re.compile(r"(?i)verif|otp|2fa|mfa|totp|code|magic|passcode|\bpin\b|confirm|login|log-in|signin|sign-in|"
                       r"reset")
CODE_CMP = re.compile(r"(?i)\b(?:code|otp|pin|passcode|verification_?code|one_?time_?code|onetimecode)\b['\"\])]*\s*"
                      r"(?:!==?|===?|!=|==)|(?:!==?|===?|!=|==)\s*[\w$.\[\]'\"]*\b(?:code|otp|pin|passcode)\b|"
                      r"where\s*:\s*\{[^}]{0,120}\b(?:code|otp|pin)\b|filter_by\([^)]{0,120}\b(?:code|otp|pin)\s*=|"
                      r"\bcompare_digest\([^()\n]{0,120}\b(?:code|otp|pin|passcode)\b|\btimingSafeEqual\([^\n]{0,160}?\b(?:code|otp|pin|passcode)\b|"
                      r"\.eq\(\s*['\"](?:code|otp|pin)['\"]|\bverify(?:_?otp|Otp|OTP|_?code|Code)\s*\(")
LIMIT = re.compile(r"(?i)rate_?limit|ratelimit|limiter|token_?bucket|throttl|slowapi|attempt|\btries\b|lockout|locked_?until|"
                   r"max_?attempts|retry_?count|\baxes\b|too many|\b429\b|brute")
MANAGED = re.compile(r"(?i)supabase\.auth\.verifyOtp|auth\.verifyOtp|signInWithOtp|clerk|signInWithPhoneNumber|PhoneAuthProvider|confirmationResult|cognito|auth0|"
                     r"verificationChecks|verify\.v2|lucia|better-auth|next-auth|authjs")
_SENT_TO_BE_CHECKED = re.compile(r"(?i)\bverifyOtp\s*\(|verificationChecks|verify\.v2|\bconfirmationResult\b")
_OWN_COMPARISON = re.compile(r"[!=]==?|\btimingSafeEqual|\bcompare_digest")
# The name is read once, from its start, and the lookahead finds the word in it: `[\w$]*word[\w$]*` tried every
# split of a long name, from every `$` in it (2 s for 2,000 characters of `$code`).
WEAK_JS = re.compile(r"(?i)(?<![\w$])(?=[\w$]*?(?:code|otp|pin|token|secret|password|passcode|nonce|reset|invite|salt|"
                     r"apikey|api_key))([\w$]+)\s*[:=](?![=>])\s{0,40}[^;\n]{0,160}?Math\.random\s*\(\s*\)")
WEAK_PY = re.compile(r"(?i)\b(?=\w*?(?:code|otp|pin|token|secret|password|passcode|nonce|reset|invite|salt))(\w+)\s*=(?!=)"
                     r"\s{0,40}[^\n]{0,160}?\brandom\.(?:randint|randrange|choice|choices|random|sample|getrandbits)\s*\(")


LOG_CALL = re.compile(r"\b(?:console|logger|logging|log|winston|pino|app\.logger)\.(?:log|info|warn|warning|error|debug|exception|critical|trace)\([^\n]{0,400}|\bprint\([^\n]{0,400}")


@lru_cache(maxsize=64)
def _limits(text: str) -> bool:
    """Whether a file limits anything. "Failed login attempt" in a log line or an answer does not, nor does writing attempts down
    without ever counting them."""
    said = LOG_CALL.sub(" ", text)
    for m in itertools.islice(_HOW_OFTEN.finditer(said), 200):  # pending.get("wrong") >= 5, and { wrong: FieldValue.increment(1) }
        if re.search(rf"\b{re.escape(m.group(1))}\b['\"\])]{{0,3}}\s?(?:\+=|\+\+|[:=,](?!=)[^,;\n]{{0,60}}(?:increment|incr\b|\+\s?1\b))", said):
            return True
    said = _PROSE.sub(" ", said)
    for m in itertools.islice(LIMIT.finditer(said), 500):
        if not re.fullmatch(r"(?i)attempt|tries", m.group()) or _COUNTED.search(said[max(0, m.start() - 80):m.end() + 120]):
            return True
    return False


_HOW_OFTEN = re.compile(r"\b(?!count\b|page\b|quantity\b|qty\b|index\b|i\b)([A-Za-z_]\w{2,40})['\"\])]{0,3}\s?(?:\|\|\s?0\)?|\?\?\s?0\)?|or\s0\)?)?\s?(?:>=?|<=?)\s?(?:\d{1,2}|[A-Z][A-Z_]{2,40})\b")
_PROSE = re.compile(r"(['\"`])(?![^'\"`\n]{0,200}(?i:too many|rate.?limit))[^'\"`\n]{1,80} [^'\"`\n]{1,300}\1")
_COUNTED = re.compile(r"(?<![=\-])[<>](?![\w/])|(?<![=\-])[<>]=|\bcount\w*\s*\(|\+\+|\+=|\bincr\w*\s*\(|\bincrement\b|(?i:max_?|remaining_?|left_?|limit_?)(?:login_?)?(?:attempt|tries)|\b(?:is_?)?(?i:locked|blocked|allowed|exceeded)\b")


def limited(h: Handler, project: Project, own: bool = False) -> bool:
    """own: the route compares the code itself, so a sign-in service named in the file counts nobody's tries for it. Whether anything counts the attempts at a route: in its file, before it, for the whole app, or in the function it hands them to."""
    if project.global_limit or h.path and any(h.path.startswith(p) for p in project.limited):
        return True
    one: Handler | None = h
    while one is not None:
        if _limits(one.guards) or _limits(one.src.text) or _says(_SENT_TO_BE_CHECKED if own else MANAGED, one.src.text):
            return True
        one = one.outer
    return False


_ERROR_CODE = re.compile(r"(?i)(?:err(?:or)?|\bex|\be|exc|exception|res(?:ponse)?|status|cause|reason|country|currency|language|locale|exit)\??!?\.$")
_LONG_ONE = re.compile(r"(?i)\b(?:invite_?code|code|token)\s?[:=]\s?(?:await\s)?(?:nanoid\(\s?(?:1[6-9]|[2-9]\d)|(?:crypto\.)?random(?:UUID|Bytes)|uuid|createToken|secrets\.token|generateId\(\s?(?:1[6-9]|[2-9]\d))")


def _no_login_code(h: Handler, m: re.Match) -> bool:
    """error.code === FOREIGN_PURCHASE and code === "not_found" ask what went wrong, an authorization code of OAuth and a UUID cannot be guessed."""
    if _ERROR_CODE.search(h.body[max(0, m.start() - 30):m.start()]) or re.match(r"[^=!]{0,60}[!=]==?\s*(?:['\"][A-Za-z_][\w.-]{2,}['\"]|[A-Z][A-Z0-9]*_[A-Z0-9_]+\b)", m.group() + h.body[m.end():m.end() + 80]):
        return True
    where = (h.path or "") + " " + h.src.rel
    if re.search(r"(?i)<uuid:|oauth|authorize|/callback", where):
        return True
    return bool(re.search(r"(?i)invit|share|join", where)) and bool(_LONG_ONE.search(h.src.text)) or bool(re.search(r"(?i)/invites?/\[", where))


def _code_handler(h: Handler, project: Project, out: Out) -> None:
    if not CODE_PATH.search((h.path or "") + " " + h.src.rel):
        return
    m = next((c for c in itertools.islice(CODE_CMP.finditer(h.body), 40) if not _no_login_code(h, c)), None)
    if not m:
        from .appshapes import compared_code

        compared_code(h, project, out)
        return
    if limited(h, project, bool(_OWN_COMPARISON.search(m.group()))):
        return
    out.add(R_CODE, "high", h.src, h.start + m.start(), f"{h.where} checks a code with no limit on wrong attempts; a "
                                                        "script can try every value")


_ORDINARY_CODE = re.compile(r"(?i)(?:area|zip|postal|post|country|colou?r|hex|status|error|exit|product|item|sku|bar|qr|source|lang(?:uage)?|currency|airport|key|dress|short|region|branch|bank|sort|dial|phone|course|class|unit|room)_?codes?$")
_MADE_UP = re.compile(r"(?i)mock|fake|demo|dummy|sample|placeholder|lorem|simulat|example|fixture|random(?:Phone|Name|Address|Data)|generate(?:Test|Dummy)")
_FUNCTION_ABOVE = re.compile(r"\bfunction\s+([\w$]{1,80})|\b(?:const|let|var)\s+([\w$]{1,80})\s*=\s*(?:useCallback\(\s*)?(?:async\s*)?(?:\([^()\n]{0,200}\)|[\w$]{1,40})\s*(?::[^=\n]{1,80})?=>|(?m:^)[ \t]{0,8}(?:(?:private|public|static|async)\s+){0,3}([\w$]{1,80})\s?\([^()\n]{0,200}\)[^;{\n]{0,80}\{")


def _no_secret(text: str, m: re.Match) -> bool:
    """areaCode, a postal code inside a sentence, and whatever a function called generateMockCalls makes up."""
    if _ORDINARY_CODE.search(m.group(1)):
        return True
    line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
    if re.search(r"[A-Za-z]\s$", line) and not re.search(r"\b(?:const|let|var|return|public|private|readonly|static|export|default)\s$", line) or line.count("`") % 2 == 1 and "${" not in line:
        return True
    above = list(_FUNCTION_ABOVE.finditer(text, max(0, m.start() - 4000), m.start()))
    return bool(above and _MADE_UP.search(next(g for g in above[-1].groups() if g)))


def _weak_codes(src: Src, out: Out) -> None:
    if src.lang == "js":
        for m in WEAK_JS.finditer(src.text):
            if _no_secret(src.text, m):
                continue
            out.add(R_CODE, "high", src, m.start(), f"{m.group(1)} is made with Math.random(), which can be predicted")
    elif src.lang == "py" and not re.search(r"SystemRandom|random\s*=\s*secrets", src.text):
        for m in WEAK_PY.finditer(src.text):
            out.add(R_CODE, "high", src, m.start(), f"{m.group(1)} is made with the random module, which can be "
                                                    "predicted; use secrets")


# ------------------------------------------------------------------------------------------------ 12. database

SQL = re.compile(r"(?is)\bselect\b.{0,400}?\bfrom\b|\binsert\s+into\b|\bupdate\s+[\w.\"`]+\s+set\b|\bdelete\s+from\b|"
                 r"\bwhere\b\s+[\w.\"`]+\s*(?:=|like|in)\b")
SAFE_PART = re.compile(r"^\s*(?:[A-Z][A-Z0-9_]*|\d+|Number\(.*\)|parseInt\(.*\)|Math\.\w+\(.*\)|int\(.*\)|"
                       r"placeholders?|\w+\.join\(\s*['\"],\s*['\"]\s*\))\s*$")
# "?, ?, ?" or "$1, $2": as many marks as there are values, which go to the database on their own.
_MARKS = re.compile(r"^\s{0,99}\(?\s{0,9}(?:['\"]\s?,\s?['\"]\.join\(\s*(?:\[?\s*f?['\"]\s?\(?(?:\?|%s|\$?\{?\w{0,12}\}?|:\w+)\)?\s?['\"]\s*(?:for\s+\w+(?:\s*,\s*\w+)?\s+in\b[^\n]*|\]\s*\*\s*[^\n]*)\)|"
                    r"\(?['\"](?:\?|%s)\s?,\s?['\"]\s*\*[^\n]*|(?:[\w$.]{1,80}|Array\([^()\n]{1,80}\)|new\s+Array\([^()\n]{1,80}\))(?:\.fill\(\s*['\"]\?['\"]\s*\)|\.map\(\s*\([^()\n]{0,40}\)\s*=>\s*(?:['\"]\?['\"]|[`'\"]\$(?:['\"]\s*\+\s*)?[\w${} +()]{1,40}`?)\s*\)))\.?[^\n]*)$")
JS_FRAGMENT_CALL = re.compile(r"\.\s*(?:whereRaw|orWhereRaw|andWhereRaw|havingRaw|orderByRaw|groupByRaw|joinRaw|fromRaw|selectRaw|columnRaw)\s*\(\s*")
JS_SQL_CALL = re.compile(r"(?<![\w$])(?:[\w$]+\s*\.\s*){0,12}(query|execute|exec|raw|run|all|get|prepare|unsafe|"
                         r"\$queryRawUnsafe|\$executeRawUnsafe|queryRawUnsafe|executeRawUnsafe)\s*\(\s*")
PY_SQL_CALL = re.compile(r"\.(?:execute|executemany|executescript|raw|extra|from_statement|exec_driver_sql|fetch|fetchrow|fetchval|fetch_all|fetch_one|fetch_val|iterate|read_sql|read_sql_query|select_one|select_all|execute_sql|executesql|query)\s*\(\s*|"
                         r"(?<![\w.])text\s*\(\s*")


_LITERAL = r"(?:'[^'\\\n]{0,200}'|\"[^\"\\\n]{0,200}\")"
_PICKED = re.compile(rf"([\w$]{{1,60}})\s*\[[^\]\n]{{1,160}}\]\s*(?:(?:\|\||\?\?)\s*(?:{_LITERAL}|\1\.\w+))?|([\w$]{{1,60}})\.get\(\s*[^,()\n]{{1,120}}(?:\([^()\n]{{0,80}}\)[^,()\n]{{0,60}})?,\s*{_LITERAL}\s*\)")
_EITHER = re.compile(rf"[^?\n]{{1,200}}\?\s*{_LITERAL}\s*:\s*{_LITERAL}|{_LITERAL}\s+if\s+[^\n]{{1,200}}\s+else\s+{_LITERAL}")


def _own_words(expr: str, text: str) -> bool:
    """A value the program chose: looked up in a table of constants (`COLUMNS[req.query.sort] || 'name'`), one of two fixed words, or a
    row of question marks."""
    expr = expr.strip().rstrip(";").strip()
    if _EITHER.fullmatch(expr) or _MARKS.match(expr):
        return True
    m = _PICKED.fullmatch(expr)
    if not m:
        return False
    table = re.search(rf"(?m)(?:^|[\s;])(?:(?:const|Object\.freeze)\s+)?{re.escape(m.group(1) or m.group(2))}\s*(?::[^=\n]{{1,80}})?=\s*(?:Object\.freeze\(\s*)?\{{([^{{}}]{{1,4000}})\}}", text)
    return bool(table and re.fullmatch(rf"\s*(?:(?:[\w$]+|{_LITERAL})\s*:\s*{_LITERAL}\s*(?:,\s*|$))+", table.group(1)))


def _from_a_list(value: str, text: str, py: bool) -> bool:
    """COLUMNS.includes(sort) ? sort : 'created_at'"""
    left = _without_questions(value, not py)
    return left != value and (not left.strip(" ;") or _own_words(left.strip(), text))


def _own_names(text: str, py: bool) -> frozenset[str]:
    decl = re.finditer(r"(?m)^[ \t]*(\w{1,60})\s*=\s*([^\n]{3,300})$" if py else r"(?:const|let|var)\s+([\w$]{1,60})\s*=\s*([^;\n]{3,300})", text)
    found: dict[str, bool] = {}
    for m in decl:
        found[m.group(1)] = found.get(m.group(1), True) and (_own_words(m.group(2), text) or _from_a_list(m.group(2), text, py))
    changed = set() if py else {m.group(2) for m in _GIVEN_AGAIN.finditer(text) if not m.group(1)}
    return frozenset(name for name, own in found.items() if own and name not in changed)


_GIVEN_AGAIN = re.compile(r"(?<![\w$.])((?:const|let|var)\s{1,9})?([\w$]{1,60})\s{0,9}\+?=(?![=>])")


def _sql_literal_unsafe(literal: str, rest: str, py: bool, own=None, fragment: bool = False) -> bool:
    """Is this string, with what follows it, SQL with data pasted in? own(expression) tells what the program chose itself. fragment: the
    call takes a piece of a query, so the words that make one need not be there."""
    own = own or (lambda expr: False)
    if py:
        fstring = re.match(r"[rRbB]?[fF]|[fF][rRbB]", literal)
        body = re.sub(r"^[rRbBfF]+", "", literal)
        if not fragment and not SQL.search(body):
            return False
        if fstring:
            return any(not SAFE_PART.match(p) and not own(p) for p in _interpolations(body))
        if re.match(r"\s*\+\s*[A-Z][A-Z0-9_]*\s*(?:$|[,)\n])", rest):
            return False  # "SELECT id FROM " + TABLE_NAME
        one = re.match(r"\s*%\s*\(?\s*([\w.]{1,120}(?:\([^()\n]{0,80}\))?)\s*,?\s*\)*\s*(?:$|[,)\n])", rest)
        return bool(re.match(r"\s*(?:%\s*[\w(\[]|\.format\s*\(|\+\s*\w)", rest)) and not (one and own(one.group(1)))
    if not fragment and not SQL.search(literal):
        return False
    if literal.startswith("`"):
        return any(not SAFE_PART.match(p) and not own(p) for p in _interpolations(literal))
    return bool(re.match(r"\s*\+\s*[\w$(]", rest))


def _string_at(text: str, pos: int, py: bool) -> tuple[str, int] | None:
    m = re.compile(r"[rRbBfFuU]{0,2}(['\"`])").match(text, pos) if py else re.compile(r"(['\"`])").match(text, pos)
    if not m:
        return None
    q = m.group(1)
    start = m.end() - 1
    if py and text.startswith(q * 3, start):
        end = text.find(q * 3, start + 3)
        end = len(text) if end < 0 else end + 3
    elif q == "`":
        end = _skip_template(text, start, min(len(text), start + 20_000))
    else:
        end = _skip_quote(text, start, q, min(len(text), start + 5000))
    return text[pos:end], end


_GROWS = {False: re.compile(r"(?<![\w$.])([\w$]{1,60})\s*(\+?=)(?![=>])\s*(?=['\"`])"), True: re.compile(r"^[ \t]*(\w{1,60})\s*(\+?=)(?!=)\s*(?=\(?\s*[rRbBfF]{0,2}['\"])", re.M)}
_ADDS = {False: re.compile(r"(?<![\w$.])([\w$]{1,60})\.push\(\s*(?=['\"`])"), True: re.compile(r"(?<![\w.])(\w{1,60})\.append\(\s*(?=[rRbBfF]{0,2}['\"])")}
# Where a value stands in a piece of SQL: in quotes, or after a comparison. `$` before it makes it the number of a parameter: `= $${i}`.
_VALUE_PLACE = re.compile(r"(?i)(?:['%]|(?:[=<>(,]|\blike|\bin|\bby|\blimit|\boffset)\s*)$")


def _pasted(literal: str, rest: str, py: bool, own) -> bool:
    """Whether a piece of a query has a value pasted into it, as opposed to a mark for one."""
    body = re.sub(r"^[rRbBfFuU]+", "", literal)
    if literal[:1] == "`" or py and re.match(r"[rRbB]?[fF]", literal):
        for m in re.finditer(r"\$\{([^{}]{1,300})\}" if not py else r"(?<!\{)\{([^{}]{1,300})\}", body):
            if _VALUE_PLACE.search(body[max(0, m.start() - 20):m.start()]) and not SAFE_PART.match(m.group(1)) and not own(m.group(1)):
                return True
        return False
    m = re.match(r"\s*\+\s*([\w$.(][^\n;+]{0,200})" if not py else r"\s*(?:\+\s*([\w.(][^\n+]{0,200})|%\s*([\w(\[][^\n]{0,200})|\.format\(([^\n]{0,200}))", rest)
    if not m or py and not m.group(1):
        return bool(m)
    return bool(_VALUE_PLACE.search(body.rstrip("'\"" if body[-1:] not in "'\"" else body[-1:])[-20:]) or body[-2:-1] in ("'", '"')) and not SAFE_PART.match(m.group(1)) and not own(m.group(1))


def _pasted_queries(text: str, py: bool, own) -> set[str]:
    """The names that hold SQL with data pasted in, also when it is put together step by step: `query += " AND name = '" + name + "'"`,
    or as a list of conditions that is joined."""
    lists = set()
    for m in itertools.islice(_ADDS[py].finditer(text), 2000):
        lit = _string_at(text, m.end(), py)
        if lit and _pasted(lit[0], text[lit[1]:lit[1] + 200], py, own):
            lists.add(m.group(1))
    joined = re.compile("|".join(rf"\.join\(\s*{re.escape(n)}\s*\)|(?<![\w$.]){re.escape(n)}\.join\(" for n in sorted(lists))) if lists else None
    sql, pasted = set(), set()
    for m in itertools.islice(_GROWS[py].finditer(text), 4000):
        name, adds = m.group(1), m.group(2) == "+="
        if text[m.end()] == "(":
            value = _value_after(text, m.end(), py)
            pieces = [x.group() for x in re.finditer(r"[rRbBfF]{0,2}(?:'[^'\n]*'|\"[^\"\n]*\")", value[:4000])]
            if SQL.search(value):
                sql.add(name)
                if any(_pasted(p, "", py, own) for p in pieces) or joined and joined.search(value):
                    pasted.add(name)
            continue
        lit = _string_at(text, m.end(), py)
        if not lit:
            continue
        rest = text[lit[1]:lit[1] + 200]
        if SQL.search(lit[0]):
            sql.add(name)
        if (_pasted(lit[0], rest, py, own) if adds else _sql_literal_unsafe(lit[0], rest, py, own)):
            pasted.add(name)
        elif held := _queries_in(lit[0], text):  # sql = f"{BASE} ORDER BY {sort}"
            sql.add(name)
            if _sql_literal_unsafe(lit[0], rest, py, lambda e, held=held: e.strip() in held or own(e), True):
                pasted.add(name)
        if joined and (joined.search(lit[0]) or joined.search(rest.split("\n", 1)[0])):
            pasted.add(name)
    return sql & pasted


MONGO = re.compile(r"mongoose|mongodb|MongoClient|pymongo|motor\.|\.collection\(")
MONGO_QUERY = re.compile(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|"
                         r"deleteMany|countDocuments|exists|find_one|update_one|delete_one)\s*\(")
SECRET_FIELD = re.compile(r"(?i)pass(?:word)?|pwd|token|code|otp|secret|hash|pin")


_BODY = r"(?:await\s+)?(?:(?:req|request|ctx\.request|ctx\.req|ctx)\.(?:body|query)|(?:req|request|c\.req)\.json\(\s*\))"
_TAIL = r"(?:\s*(?:\|\||\?\?)\s*(?:\{\s*\}|''|\"\"|null|undefined))?(?:\s+as\s+[\w<>\[\], .]{1,80})?\s*"
_STEPS = r"(?:\??\.[\w$]{1,60}|\[\s*['\"][\w$-]{1,60}['\"]\s*\]){1,8}"


def _as_sent(body: str, given: tuple = (), values: tuple = ()) -> tuple[str, set[str]]:
    """What in a handler still has the shape the client gave it, an object with operators included: a pattern for the whole body, and the
    names taken straight out of it. String(...), a schema's parse() and the parts of an address have made text of it."""
    whole: set[str] = set(given)
    names: set[str] = set(values)
    decls = [(m.group(1).strip(), m.group(2).strip().rstrip(";")) for m in JS_DECL.finditer(body)]
    root = "(?:" + "|".join([_BODY, *(re.escape(w) for w in sorted(whole))]) + ")"
    for _ in range(3):
        before = len(whole) + len(names)
        for lhs, rhs in decls:
            rhs = re.sub(r"^\(([^()]*(?:\([^()]*\)[^()]*)?)\)", r"\1", rhs)
            if re.fullmatch(rf"{root}{_TAIL}", rhs):
                if lhs[0] == "{":
                    names.update(_lhs_names(lhs))
                elif lhs[0] != "[":
                    whole.add(lhs)
            elif lhs[0] not in "{[" and re.fullmatch(rf"{root}{_STEPS}{_TAIL}", rhs):
                names.add(lhs)
        root = "(?:" + "|".join([_BODY, *(re.escape(w) for w in sorted(whole))]) + ")"
        if len(whole) + len(names) == before:
            break
    made_text = {n for n in names if re.search(rf"\b(?:String|Number|parseInt|parseFloat|BigInt|ObjectId|isValidObjectId|isValid|isEmail|parse|safeParse|parseAsync|validate\w*|sanitize\w*|escape\w*)\s*\(\s*{re.escape(n)}\b|"
                                               rf"\btypeof\s+{re.escape(n)}\b", body)}
    return root, names - made_text


def _sent_keys(selector: str, root: str, names: set[str], depth: int = 0) -> list[str]:
    """The keys of a MongoDB filter whose value is what the client sent, at any depth ($and, $or)."""
    out: list[str] = []
    for entry in _top_level(selector)[:200]:
        entry = entry.strip()
        kv = re.match(r"(?:([\w$]+)|['\"]([\w$.]+)['\"])\s*:\s*", entry)
        key, value = ((kv.group(1) or kv.group(2)), entry[kv.end():].strip()) if kv else (entry, entry)
        if entry.startswith("..."):
            key, value = "the filter", entry[3:].strip()
            if re.fullmatch(rf"{root}{_TAIL}", value):
                out.append(key)
            continue
        if value[:1] in ("{", "[") and depth < 5:
            out += _sent_keys(value, root, names, depth + 1)
        elif value in names or re.fullmatch(rf"{root}{_STEPS}{_TAIL}", value):
            out.append(key)
    return out


def _outermost(h: Handler) -> Handler:
    while h.outer:
        h = h.outer
    return h


def _nosql(h: Handler, project: Project, out: Out) -> None:
    """A request value placed in a MongoDB query as it came: JSON and query strings can carry {"$ne": null}."""
    if h.src.lang != "js" or not (_says(MONGO, h.src.text) or project.deps & {"mongoose", "mongodb"}):
        return
    if project.deps & {"express-mongo-sanitize", "mongo-sanitize"} or re.search(r"\bsanitizeFilter\b", h.src.text) or re.search(r"(?i)valid|celebrate|schema|sanitiz", _outermost(h).guards):
        return
    root = None
    for m in MONGO_QUERY.finditer(h.body):
        first = _value_after(_no_comments(_call_args(h.src.text, h.start + m.end() - 1)).strip(), 0).strip()
        if root is None:
            root, names = _as_sent(h.body, h.raw if h.outer else (), h.as_sent)
        if re.fullmatch(rf"{root}{_TAIL}", first):
            raw = ["the whole filter"]
        elif not first.startswith("{") or re.search(r"\bwhere\s*:", first):
            continue  # where: is Sequelize or Prisma, which do not read operators from plain values
        else:
            raw = _sent_keys(first, root, names)
        if raw:
            sev = "high" if any(SECRET_FIELD.search(k) for k in raw) else "medium"
            src, at, by = _in_route(h, m.start())
            out.add(R_DB, sev, src, at, f"{', '.join(raw)} goes into the MongoDB query{by} as the "
                                                           "client sent it: {\"$ne\": null} would match any record")
            return


def _queries_in(literal: str, text: str) -> set[str]:
    from .appshapes import queries_in

    return queries_in(literal, text) if "{" in literal else set()


def _sql(src: Src, out: Out) -> None:
    from .appshapes import built_conditions

    text, py = src.text, src.lang == "py"
    if src.lang not in ("js", "py"):
        return
    for m in re.finditer(r"['\"]?\$where['\"]?\s*:\s*", text):
        value = _value_after(text, m.end(), py)
        if "${" in value or re.search(r"[rR]?[fF]['\"]", value[:3]) or re.search(r"['\"`]\s*\+", value):
            out.add(R_DB, "high", src, m.start(), "a MongoDB $where runs JavaScript built from data: the data can "
                                                  "rewrite the query")
    names: list = []

    known: dict[str, bool] = {}

    def own(expr: str) -> bool:
        if not names:
            names.append(_own_names(text, py))
        if expr not in known:
            known[expr] = expr.strip() in names[0] or _own_words(expr, text) or (bool(elsewhere._META.fullmatch(expr.strip())) if py else elsewhere.own_sql(expr, text))
        return known[expr]

    sev = "low" if elsewhere.never_served(src.rel) else "high"  # a script or a migration takes nothing from a visitor
    variables = _pasted_queries(text, py, own)
    for m in (PY_SQL_CALL if py else JS_SQL_CALL).finditer(text):
        pos = m.end()
        lit = _string_at(text, pos, py)
        if lit:
            rest = text[lit[1]:lit[1] + 40]
            unsafe = _sql_literal_unsafe(lit[0], rest, py, own)
            if not unsafe and (held := _queries_in(lit[0], text)):
                unsafe = _sql_literal_unsafe(lit[0], rest, py, lambda e, held=held: e.strip() in held or own(e), True)
        else:
            name = re.match(r"([\w$]+)\s*[,)]", text[pos:pos + 80])
            unsafe = bool(name and name.group(1) in variables)
        if unsafe:
            out.add(R_DB, sev, src, m.start(), "SQL is built from strings with data pasted in: the data can rewrite "
                                                  "the query")
    for m in JS_FRAGMENT_CALL.finditer(text) if not py and "Raw" in text else ():
        lit = _string_at(text, m.end(), py)
        if lit and _sql_literal_unsafe(lit[0], text[lit[1]:lit[1] + 40], py, own, True):
            out.add(R_DB, sev, src, m.start(), "SQL is built from strings with data pasted in: the data can rewrite the query")
    for at in built_conditions(src, own):
        out.add(R_DB, "high", src, at, "a condition of a query is built from strings with data pasted in: the data can rewrite the query")


POSTGREST = re.compile(r"\.\s*(?:or|filter|not)\s*\(\s*(?=`)")


_SUPABASE = re.compile(r"(?i)supabase|postgrest")


def _postgrest(h: Handler, out: Out) -> None:
    """Supabase's .or() takes a filter written as text: a comma or a bracket in the value adds conditions of its own."""
    if h.src.lang != "js" or h.src.client or not _says(_SUPABASE, h.src.text):
        return
    for m in POSTGREST.finditer(h.body):
        lit = _string_at(h.src.text, h.start + m.end(), False)
        if lit and any(h.taint.touches(p) and not re.search(r"(?i)\breplace(?:All)?\s*\(|escape|sanitiz|Number\(|parseInt\(", p) for p in _interpolations(lit[0])):
            out.add(R_DB, "high", h.src, h.start + m.start(), "the filter given to Supabase is built from the request: a comma in the value adds conditions, so a visitor can read rows the query meant to leave out")
            return


TABLE = r"((?:\"?\w+\"?\.)?\"?\w+\"?)"


def _table(name: str) -> tuple[str, str]:
    name = name.replace('"', "").lower()
    schema, _, table = name.rpartition(".")
    return schema or "public", table


SQL_NOISE = re.compile(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?\*/", re.S)
TABLE_NC = r"(?:\"?\w+\"?\.)?\"?\w+\"?"
POLICY_NAME = r"(\"(?:[^\"]|\"\")+\"|\w+)"
MIGRATION_DIR = re.compile(r"(?:^|/)migrations?/")
RLS_EVENT = re.compile(
    rf"\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?P<ct>{TABLE_NC})"
    rf"|\bdrop\s+table\s+(?:if\s+exists\s+)?(?P<dt>{TABLE_NC}(?:\s*,\s*{TABLE_NC})*)"
    rf"|\balter\s+table\s+(?:(?:if\s+exists|only)\s+)*(?P<rt>{TABLE_NC})\s+(?P<rls>enable|disable)\s+row\s+level\s+"
    r"security"
    rf"|\bcreate\s+policy\s+(?P<cp>{POLICY_NAME[1:-1]})\s+on\s+(?P<cpt>{TABLE_NC})"
    rf"|\bdrop\s+policy\s+(?:if\s+exists\s+)?(?P<dp>{POLICY_NAME[1:-1]})\s+on\s+(?P<dpt>{TABLE_NC})"
    rf"|\balter\s+policy\s+(?P<ap>{POLICY_NAME[1:-1]})\s+on\s+(?P<apt>{TABLE_NC})", re.I)
OPEN_CLAUSE = re.compile(r"(?i)\b(?:using|with\s+check)\s*\(\s*true\s*\)")
_OWNER_NAME = r"(?=\w*(?:user|owner|author|creator|created_by|account|customer|member))(\w+)"
NULL_OWNER = re.compile(rf"(?i)\bor\s+(?:\(\s*)?(?:\w+\.)?{_OWNER_NAME}\s+is\s+null\b|\b(?:\w+\.)?{_OWNER_NAME}\s+is\s+null\s+or\b")
SERVICE_ONLY = re.compile(r"(?i)\bto\s+(?:service_role|postgres|supabase_admin)(?:\s*,\s*(?:service_role|postgres|"
                          r"supabase_admin))*\b")
PUBLIC_FORM = re.compile(r"(?i)wait_?list|sign_?ups?|early_?access|newsletter|subscribers?|contact|feedback|inquir|"
                         r"enquir|leads?\b|rsvp|survey|page_?views?|analytics")


def _sql_code(text: str) -> str:
    """SQL with comments blanked out (same length, newlines kept), so positions still point at the right line."""
    return SQL_NOISE.sub(lambda m: m.group(0) if m.group(0).startswith("'") else re.sub(r"[^\n]", " ", m.group(0)),
                         text)


def _policy_name(raw: str) -> str:
    return raw[1:-1].replace('""', '"') if raw.startswith('"') else raw.lower()


def _only_signed_in(statement: str, action: str) -> bool:
    """Whether all a policy asks for is a sign-in."""
    m = re.search(r"(?i)\bwith\s+check\s*(?=\()" if action == "insert" else r"(?i)\busing\s*(?=\()", statement)
    if not m:
        return False
    clause = statement[m.end():_close(statement, m.end())].lower()
    bare = re.sub(r"::\s*text|\bselect\b|\bas\s+\w+|[()\s]", "", clause)
    return bare in ("auth.role='authenticated'", "'authenticated'=auth.role", "auth.uidisnotnull", "auth.jwtisnotnull", "auth.jwt->>'role'='authenticated'",
                    "auth.role='authenticated'andauth.uidisnotnull", "auth.uidisnotnullandauth.role='authenticated'")


_ROLE = r'(?:"[^"\n]{0,80}"|\w{1,60})'
_POLICY_PARTS = (re.compile(rf"(?i)(?<!rename\s)\bto\s{{1,9}}{_ROLE}(?:\s{{0,9}},\s{{0,9}}{_ROLE}){{0,20}}"), re.compile(r"(?i)\busing\s*(?=\()"), re.compile(r"(?i)\bwith\s+check\s*(?=\()"))


_QUOTED_NAME = re.compile(r'"[^"\n]{0,200}"')


def _altered(statement: str, change: str) -> str:
    """A policy after ALTER POLICY: what the change says anew stands in the place of what was said, the rest stays."""
    for part in _POLICY_PARTS:
        old, new = part.search(_QUOTED_NAME.sub(lambda m: '"' + "_" * (len(m.group()) - 2) + '"', statement)), part.search(change)
        if not new:
            continue
        said = change[new.start():_close(change, new.end()) if change[new.end():new.end() + 1] == "(" else new.end()]
        if old:
            statement = statement[:old.start()] + said + statement[_close(statement, old.end()) if statement[old.end():old.end() + 1] == "(" else old.end():]
        else:
            statement += " " + said
    return statement


# A column that makes a row somebody's, or tells something about a person.
_OF_SOMEBODY = re.compile(r"(?i)(?:user|owner|author|member|customer|patient|client|creator|created_by|uploaded_by|email|phone|address|full_?name|first_?name|birth|iban|salary|secret|token|password|amount)\w{0,60}[\"`]?\s{1,40}(?:uuid|text|varchar|character|citext|bigint|int|numeric|date)")
_SET_UP_ELSEWHERE = re.compile(r"(?i)^(?!supabase/)(?:[^/]+/){0,6}(?:db|database|docker|ci|scripts|postgres)/(?:[^/]+/){0,3}(?:init|schema|setup|structure|seed)[\w.-]*\.sql$")


def _rls(project: Project, out: Out) -> None:
    """Replay the SQL in the order it is applied (schema files first, then migrations by file name) and report what
    the final database has: tables without row level security and policies that are still open."""
    sql = [s for s in project.srcs.values() if s.lang == "sql"]
    if not sql or not ("supabase" in project.kinds or any(s.rel.startswith("supabase/") for s in sql)):
        return
    if any(re.search(r"(?:^|/)supabase/migrations/", s.rel) for s in sql):
        sql = [s for s in sql if not _SET_UP_ELSEWHERE.search(s.rel)]  # db/init.sql fills the container of a test: the database online is made of the migrations
    order = sorted((s for s in sql if not MIGRATION_DIR.search(s.rel)), key=lambda s: s.rel) + \
        sorted((s for s in sql if MIGRATION_DIR.search(s.rel)), key=lambda s: (posixpath.basename(s.rel), s.rel))
    created: dict[tuple, tuple] = {}  # table -> (src, pos) of the create that stands
    rls: dict[tuple, tuple] = {}  # table -> (on, src, pos) of the last enable or disable
    policies: dict[tuple, tuple] = {}  # (table, name) -> (src, pos, statement)
    codes = [(s.rel, _sql_code(s.text)) for s in order]
    failing = elsewhere.cannot_apply(codes)
    for s, (_, code) in zip(order, codes, strict=True):
        if s.rel in failing:
            continue  # it makes a table that is there already, so the database takes nothing of it
        for m in RLS_EVENT.finditer(code):
            if m.group("ct"):
                created[_table(m.group("ct"))] = (s, m.start())
            elif m.group("dt"):
                for name in m.group("dt").split(","):
                    t = _table(name.strip())
                    created.pop(t, None)
                    rls.pop(t, None)
                    for key in [k for k in policies if k[0] == t]:
                        del policies[key]
            elif m.group("rt"):
                rls[_table(m.group("rt"))] = (m.group("rls").lower() == "enable", s, m.start())
            elif m.group("cp"):
                end = code.find(";", m.end())
                policies[(_table(m.group("cpt")), _policy_name(m.group("cp")))] = \
                    (s, m.start(), code[m.start():len(code) if end < 0 else end])
            elif m.group("dp"):
                policies.pop((_table(m.group("dpt")), _policy_name(m.group("dp"))), None)
            elif m.group("ap"):
                key = (_table(m.group("apt")), _policy_name(m.group("ap")))
                end = code.find(";", m.end())
                if key in policies:
                    s0, p0, stmt = policies[key]
                    policies[key] = (s0, p0, _altered(stmt, code[m.end():len(code) if end < 0 else end]))
    for (schema, table), (s, pos) in created.items():
        state = rls.get((schema, table))
        if schema == "public" and not (state and state[0]):
            if state:
                out.add(R_DB, "high", state[1], state[2], f"row level security is switched off on {table}")
            else:
                out.add(R_DB, "high", s, pos, f"table {table} has no row level security: anyone with the anon key in "
                                              "your web page can read and change it")
    for (schema, table), (on, s, pos) in rls.items():
        if not on and (schema, table) not in created:
            out.add(R_DB, "high", s, pos, f"row level security is switched off on {table}")
    columns = {}
    for (_, table), (s, pos) in created.items():
        at = s.text.find("(", pos, pos + 300)
        columns[table] = s.text[at:_close(s.text, at)] if at >= 0 else ""
    for ((_, table), _name), (s, pos, stmt) in policies.items():
        stmt = re.sub(r'"(?:[^"\n]|"")*"', '""', stmt, count=1)  # CREATE POLICY "may read for all" … FOR SELECT
        if SERVICE_ONLY.search(stmt):
            continue  # the service role skips row level security anyway
        action = (re.search(r"(?i)\bfor\s+(all|select|insert|update|delete)\b", stmt) or [None, "all"])[1].lower()
        if OPEN_CLAUSE.search(stmt):
            if action == "select":
                sev = "medium" if PRIVATE.search(table) and (table not in columns or not columns[table] or _OF_SOMEBODY.search(columns[table])) else "low"
            elif action == "insert" and PUBLIC_FORM.search(table):
                sev = "low"  # a public sign-up or contact form: anyone may add a row, by design
            else:
                sev = "high"
            who = "any signed-in user" if re.search(r"(?i)\bto\s+authenticated\b", stmt) else "anyone"
            out.add(R_DB, sev, s, pos, f"the policy on {table} lets {who} {action} every row (using true)")
        elif _only_signed_in(stmt, action):
            sev = "low" if action == "insert" or action == "select" and not PRIVATE.search(table) else "medium" if action == "select" or not PRIVATE.search(table) else "high"
            out.add(R_DB, sev, s, pos, f"the policy on {table} lets any signed-in user {action} every row, not only their own: compare auth.uid() with the owner's column")
        elif NULL_OWNER.search(stmt):
            col = next(g for g in NULL_OWNER.search(stmt).groups() if g)
            # adding rows with no owner is how anonymous events and forms work; reading or changing them is the hole
            verb = {"all": "read and change", "select": "read", "update": "change"}.get(action, action)
            if action == "insert":
                out.add(R_DB, "low", s, pos, f"the policy on {table} lets anyone add rows with no {col}")
            else:
                out.add(R_DB, "medium", s, pos, f"the policy on {table} lets anyone {verb} the rows whose {col} is "
                                                "empty")


def _firebase(src: Src, out: Out) -> None:
    text = src.text
    if posixpath.basename(src.rel) == "database.rules.json" or ('"rules"' in text and src.rel.endswith(".json")
                                                                 and '".read"' in text):
        for m in re.finditer(r"\"\.(read|write)\"\s*:\s*(?:true|\"true\")", text):
            out.add(R_DB, "high" if m.group(1) == "write" else "medium", src, m.start(),
                    f"the Realtime Database lets anyone {m.group(1)}")
        return
    if src.lang != "rules" or not re.search(r"service\s+(?:cloud\.firestore|firebase\.storage)", text):
        return
    for m in re.finditer(r"\ballow\s[\w\s,]{1,200}(?::\s{0,20}if\s{1,20}true\s{0,20})?;", text):
        out.add(R_DB, "high", src, m.start(), "this rule lets anyone in")
    for m in re.finditer(r"request\.time\s*<\s*timestamp\.date\s*\(", text):
        out.add(R_DB, "high", src, m.start(), "test-mode rules: until that date anyone can read and write everything")
    helpers = {m.group(1): m.group(2) for m in re.finditer(r"\bfunction\s+(\w{1,60})\s*\(\s*\)\s*\{\s*return\s+([^;{}]{1,600});?\s*\}", text)}
    places = [(m.start(), _close(text, m.end() - 1), m.group(1)) for m in re.finditer(r"\bmatch\s*((?:/(?:\{[^{}\n]{1,80}\}|[^\s{}/]{1,80})){1,20})\s*\{", text)]
    for m in re.finditer(r"\ballow\s+([a-z][a-z,\s]{0,60}?)\s*:\s*if\s+([^;]{1,600});", text):
        condition = m.group(2)
        for _ in range(4):
            condition = re.sub(r"\b(\w{1,60})\(\s*\)", lambda c: f"({helpers[c.group(1)]})" if c.group(1) in helpers else c.group(), condition)[:4000]
        if "request.auth" not in condition or re.sub(r"request\.auth(?:\.uid|\.token)?\s*!=\s*null|null\s*!=\s*request\.auth(?:\.uid)?|&&|\|\||\btrue\b|[()\s]", "", condition):
            continue  # it asks for more than a sign-in
        path = min(((b - a, p) for a, b, p in places if a < m.start() < b), default=(0, ""))[1]
        words = set(re.findall(r"[a-z]+", m.group(1)))
        changes = bool(words & {"write", "update", "delete"})
        if "=**}" in path:
            out.add(R_DB, "high" if changes else "medium", src, m.start(), f"any signed-in user can {'read and change' if changes and words & {'read', 'write'} else 'change' if changes else 'read'} every document below {path}, other people's included")
        elif PRIVATE.search(path) or re.search(r"\{(?:user|uid|owner)", path):
            if words - {"create"}:
                out.add(R_DB, "high" if changes else "medium", src, m.start(), f"any signed-in user can {'change' if changes else 'read'} every record in {path}: compare request.auth.uid with the owner")
        elif changes:
            out.add(R_DB, "medium", src, m.start(), f"any signed-in user can change every record in {path}, whoever made it")


# ------------------------------------------------------------------------------------------------ 14. uploads

TYPE_CHECK = re.compile(r"\.type\b|mimetype|\bmime\b|content_?[tT]ype|fileTypeFromBuffer|file-type|\bmagic\b|imghdr|"
                        r"sharp\s*\(|ALLOWED|allowed|\baccept\b|Image\.open|\bPIL\b|filetype\.|\.verify\(\)")
FS_WRITE = re.compile(r"\b(?:writeFile|writeFileSync|createWriteStream)\s*\(")
STORE_WRITE = re.compile(r"\.upload\s*\(|\bput\s*\(|PutObjectCommand|uploadBytes\w{0,40}\s*\(")
SVG = re.compile(r"image/svg\+xml|['\"]\.?svg['\"]")
OTHER_IMAGE = re.compile(r"image/(?:png|jpe?g|gif|webp|avif)|['\"]\.?(?:png|jpe?g|gif|webp|avif)['\"]")
PY_STORE = re.compile(r"\.save\s*\(|shutil\.copyfileobj\s*\(|\bopen\s{0,9}\([^)\n]{0,200}['\"]wb?['\"]|upload_fileobj\s*\(|"
                      r"put_object\s*\(|\.upload\s*\(|default_storage\.save\s*\(")


_SERVES = re.compile(r"\b(?:express|app|router|fastify|server|serve)\s*\.\s*static\s*\(|\bserveStatic\s*\(|@fastify/static|\bkoa-static\b|\bserve-static\b|\bsendFile\s*\(")


_THE_FILE = re.compile(r"\b(?:req|request|ctx|c)\.files?\b|\bfile\.(?:buffer|path|stream)\b")
_HANDED = re.compile(r"(?<![\w$.])((?:[\w$]{1,60}\.){0,3}[\w$]{1,80})\s*\(")


def _file_goes_to(src: Src, helpers) -> list[str]:
    """The files whose functions are given the upload: storeAvatar(userId, req.file.buffer)."""
    out = []
    for m in itertools.islice(_HANDED.finditer(src.text), 1000) if helpers is not None and _THE_FILE.search(src.text) else ():
        if _THE_FILE.search(_call_args(src.text, m.end() - 1)[:400]):
            out += [f.src.text for f in helpers.by_name(m.group(1), src.text)]
    return out


def _uploads(src: Src, project: Project, out: Out, helpers=None) -> None:
    text = src.text
    if src.lang == "js":
        for m in re.finditer(r"\bdiskStorage\s*\(", text):
            args = _call_args(text, m.end() - 1)
            fn = re.search(r"\bfilename\s*[:(]", args)
            sanitized = re.search(r"(?:sanitiz\w{0,40}|basename|slugify|filenamify)\s{0,9}\(\s{0,40}\w{1,60}\.originalname", args)
            if re.search(r"randomUUID|uuid|nanoid|randomBytes|ulid|cuid", args) and re.search(r"extname\(\s*\w+\.originalname", args) and not re.search(r"(?<!\w)\w+\.originalname\b(?!\s*\))", args):
                # A name of its own and the extension the uploader sent. The type a browser names is the uploader's to choose too, so this is safe
                # where the extension itself is checked, or where nobody can open what lies in the folder.
                sanitized = bool(re.search(r"(?:includes|test|has|indexOf|match)\s*\([^)\n]{0,80}\bext", text)) or \
                    TYPE_CHECK.search(text) and not re.search(r"(?i)[\"'`][^\"'`\n]{0,60}\b(?:public|static|www)\b", args) and not any(_SERVES.search(s.text) for s in project.srcs.values())
            if fn and "originalname" in args[fn.start():] and not sanitized:
                part = args[fn.start():]
                only_ext = re.search(r"extname\(\s*\w+\.originalname\s*\)", part) and \
                    not re.search(r"(?<!extname\()\b\w+\.originalname\b(?!\s*\))", part.replace("extname(", "extname("))
                out.add(R_UPLOAD, "medium" if only_ext else "high", src, m.start(),
                        "uploads are saved under the name the uploader chose, so they pick the extension (.html, .svg) "
                        "or a path")
        for m in re.finditer(r"(?<![\w$])([\w$]+)\s{0,9}=\s{0,9}req\.files\s*(?:\.\s*[\w$]+|\[\s*['\"][\w-]+['\"]\s*\])", text):
            var = re.escape(m.group(1))  # express-fileupload: the file object, then file.mv(destination)
            built = _name_rx(re.findall(rf"(?<![\w$])([\w$]+)\s{{0,9}}=\s{{0,9}}[^;\n]{{0,400}}(?<![\w$]){var}\.name\b", text))
            for mv in re.finditer(rf"(?<![\w$.]){var}\.mv\s*\(", text):
                dest = re.split(r",(?![^(\[{]{0,400}[)\]}])", _call_args(text, mv.end() - 1))[0]
                if (re.search(rf"(?<![\w$]){var}\.name\b", dest) or (built and built.search(dest))) and \
                        not re.search(r"sanitiz|basename|slugify|randomUUID|uuid|nanoid", dest):
                    out.add(R_UPLOAD, "high", src, mv.start(), "the upload is saved under the name the uploader sent, "
                                                               "so they pick the extension (.html, .svg) or a path")
                    break
        if re.search(r"\bmulter\s*\(", text) and "fileFilter" not in text and not TYPE_CHECK.search(text):
            m = re.search(r"\bmulter\s*\(", text)
            there = _file_goes_to(src, helpers)
            # Looked at in the function it is given to, or read in memory (a CSV that is parsed) and stored nowhere.
            if not any(TYPE_CHECK.search(x) for x in there) and not ("memoryStorage" in text and not any(FS_WRITE.search(x) or STORE_WRITE.search(x) for x in (text, *there)) and re.search(r"\bparse\w*\s*\(|\bread\s*\(|\bcsv\b|xlsx|pdf-?parse|JSON\.parse", text)):
                out.add(R_UPLOAD, "medium", src, m.start(), "multer accepts any file type; add a fileFilter and limits")
        file_vars = set(re.findall(r"(?:const|let|var)\s+([\w$]+)\s*=\s*[^;\n]{0,80}\.get\(\s*['\"][\w-]+['\"]\s*\)\s*"
                                   r"as\s+File\b", text))
        file_vars |= set(re.findall(r"(?<![\w$])([\w$]+)\s{1,9}instanceof\s+File\b", text))
        if file_vars and (FS_WRITE.search(text) or STORE_WRITE.search(text)):
            names = "|".join(map(re.escape, file_vars))
            for w in list(FS_WRITE.finditer(text)) + list(STORE_WRITE.finditer(text)):
                args = _call_args(text, w.end() - 1)
                if re.search(rf"(?<![\w$.])(?:{names})\.name\b", args) and not re.search(r"sanitiz|basename|slugify",
                                                                                          args):
                    fs = bool(FS_WRITE.match(text, w.start()))
                    out.add(R_UPLOAD, "high" if fs else "medium", src, w.start(),
                            "the file is stored under the name the uploader sent" +
                            (", which can climb out of the folder" if fs else ""))
                    break
            if not TYPE_CHECK.search(text):
                out.add(R_UPLOAD, "medium", src, (FS_WRITE.search(text) or STORE_WRITE.search(text)).start(),
                        "uploads are stored without checking their type or size")
    elif src.lang == "py":
        if ("request.files" in text or "UploadFile" in text or "request.FILES" in text) and PY_STORE.search(text):
            for m in re.finditer(r"\.save\s*\(|\bopen\s*\(", text):
                args = _call_args(text, m.end() - 1, py=True)
                if re.search(r"\.filename\b", args) and "secure_filename" not in args and \
                        (m.group(0).startswith(".save") or re.search(r"['\"]w", args)):
                    out.add(R_UPLOAD, "high", src, m.start(), "the upload is saved under the name the uploader sent; "
                                                              "use secure_filename or a generated name")
                    break
            if not TYPE_CHECK.search(text):
                m = re.search(r"request\.files|UploadFile|request\.FILES", text)
                out.add(R_UPLOAD, "medium", src, m.start(), "uploads are stored without checking their type or size")
    if src.lang in ("js", "py") and re.search(r"upload|multer|request\.files|UploadFile|formData", text, re.I):
        for m in SVG.finditer(text):
            line = src.line_text(m.start())
            if re.search(r"(?i)allow|accept|types?|mime|ext", line) and OTHER_IMAGE.search(line) and not (src.client and re.search(r"\baccept=", line)):  # what a browser offers to choose from; what is let in is for the server to say
                out.add(R_UPLOAD, "medium", src, m.start(), "SVG uploads are allowed; an SVG can carry script")
                break


# ------------------------------------------------------------------------------------------------ 15. commands, files, addresses
# In pah/reach.py, which follows a value through the functions of the app.


# ------------------------------------------------------------------------------------------------ running it

def _function_at(src: Src, h: Handler) -> str:
    return next((name for name, _, start, end, _ in js_functions(src.text) if start == h.start and end == h.end), "") if src.lang == "js" else ""


def analyze(project: Project, out: Out, local: bool = False) -> None:
    from .appshapes import below_zero, kept_names, sql_pieces, unsigned_payment, weak_digits
    from .frameworks import procedure_kinds, say_who_may_call, unchecked_body
    from .handed import granted_by_schema, report_inner
    from .reach import Helpers, look
    from .signins import endless_logins, mounted_guards, routed_functions, unsigned_events, unverified_tokens, view_paths

    from .leftopen import (believed_ids, forms_that_make_admins, known_secrets, lists_of_others, opened_as_it_stands, role_asked_when_shown,
                           session_numbers, words_in_scripts)
    from .modeltools import _tools, model_tools

    helpers = Helpers(project)

    def by_schema(h: Handler, out: Out) -> None:
        if granted := granted_by_schema(h, helpers):
            out.add(R_MASS, "high", h.src, granted[0], f"{granted[1]} is one of the fields the form lets through, so whoever fills it in sets their own")

    mounted, views = ({}, {}) if local else (mounted_guards(project), view_paths(project))
    controllers = {} if local else routed_functions(project, mounted)
    kinds, hung = ({}, {}) if local else procedure_kinds(project)
    for src in project.srcs.values():
        if src.lang in ("js", "tmpl", "py"):
            _xss(src, out, helpers)
        _browser_keys(src, out)
        if src.lang in ("js", "py"):
            _prompt_file(src, out)
            model_tools(src, out)
            believed_ids(src, out, _tools)
            known_secrets(src, project, out)
            session_numbers(src, out)
            forms_that_make_admins(src, project, out)
            opened_as_it_stands(src, project, out)
            _mass_file(src, out)
            _sql(src, out)
            _weak_codes(src, out)
            weak_digits(src, out)
            _uploads(src, project, out, helpers)
            if src.lang == "js":
                kept_names(src, project, out)
            _payment_client(src, out)
            unverified_tokens(src, out, project)
            if not local:
                _quantity_schema(src, out)
                if src.lang == "js":
                    _admin_mounts(src, project, out)
                else:
                    _drf(src, out, project)
        elif src.lang == "sql":
            _mass_file(src, out)
        if src.lang in ("rules", "other") and not local:
            _firebase(src, out)
        if src.lang not in ("js", "py"):
            continue
        handlers = _js_handlers(src) if src.lang == "js" else _py_handlers(src)
        if any(h.kind == "file" for h in handlers) and elsewhere.no_address(src, project):
            handlers = [h for h in handlers if h.kind != "file"]
        for h in handlers:
            if h.typed:
                h.raw += unchecked_body(h, project)
            if src.rel in mounted:
                h.guards += "\n" + mounted[src.rel]
            if h.kind == "action" and (kinds or hung):
                say_who_may_call(h, kinds, hung)
            if not h.path and h.kind == "route" and src.rel in controllers and (at := _function_at(src, h)) in controllers[src.rel]:
                h.method, h.path, stands = controllers[src.rel][at]
                h.guards += "\n" + stands
            if views and not h.path and (named := re.match(r"\s*(?:async\s+)?def\s+(\w+)", src.text[h.start:h.start + 200])):
                h.path = views.get(named.group(1), "")
            before = len(out.findings)
            project.asked.append(h)
            _xss_handler(h, out, helpers)
            _prompt_handler(h, out, helpers)
            _mass_handler(h, out, project)
            _price(h, out)
            _payment_handler(h, out, helpers, handlers)
            unsigned_payment(h, out, helpers, handlers)
            sql_pieces(h, out)
            unsigned_events(h, out, helpers, handlers)
            _nosql(h, project, out)
            _postgrest(h, out)
            look(h, helpers, out)
            if not local:
                _idor(h, project, out, helpers)
                if not any(f.rule == R_IDOR for f in out.findings[before:]):
                    lists_of_others(h, project, out)
                _admin_handler(h, project, out)
                role_asked_when_shown(h, out)
                _race(h, out)
                _quantity(h, out)
                if not any(f.rule == R_QUANTITY for f in out.findings[before:]):
                    below_zero(h, out, helpers)
                _code_handler(h, project, out)
                endless_logins(h, project, out)
                by_schema(h, out)
            if h.kind != "page" and not src.client:
                checks = [lambda g, o: _prompt_handler(g, o, helpers), _price, lambda g, o: _mass_handler(g, o, project), lambda g, o, others=handlers: unsigned_payment(g, o, helpers, others), sql_pieces, lambda g, o: _nosql(g, project, o)]
                if not local:
                    checks += [lambda g, o: _idor(g, project, o, helpers), _race, lambda g, o: below_zero(g, o, helpers), lambda g, o: _code_handler(g, project, o), lambda g, o: endless_logins(g, project, o), by_schema]
                report_inner(h, helpers, out, before, checks)
    words_in_scripts(project, out)
    if not local:
        _rls(project, out)
        out.findings[:] = _where_it_shows(_still_there(project, out.findings))
    _secret_files(project, out) if not local else _local_secrets(project, out)


def _local_secrets(project: Project, out: Out) -> None:
    for src in project.srcs.values():
        if src.client or src.lang == "env":
            continue
        for pos, kind, head in _secrets(src.raw or src.text):
            out.add(R_SECRET, "high", src, pos, f"{kind} written into the code", evidence=f"{kind} starting {head}…")


def _decode(data) -> str | None:
    if isinstance(data, str):
        return data
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def check_files(files: dict, *, target: str = "(in memory)", git: dict | None = None, seen: list | None = None) -> Report:
    """Check files held in memory, keyed by their path from the app's root. git: tracked, untracked (not ignored) and
    history (paths ever added) sets, or None outside a repository."""
    started = time.monotonic()
    texts, count = {}, 0
    names = {rel.replace("\\", "/") for rel in files}
    foreign: dict[str, list[str]] = {}  # server code in a language this check does not read
    built: list[str] = []  # server code that lies in built or generated files
    for rel, data in files.items():
        rel = rel.replace("\\", "/")
        folder = _left_out(rel.split("/")[:-1], names.__contains__)
        if folder and folder.rsplit("/", 1)[-1] not in OUTPUT_DIRS:
            continue
        text = _decode(data)
        if folder:
            if text and posixpath.splitext(rel.lower())[1] in JS_EXT | PY_EXT and SERVES.search(text[:MAX_BYTES]):
                built.append(rel)
            continue
        count += 1
        if text is None:
            continue
        if len(text) > MAX_BYTES:
            if posixpath.splitext(rel.lower())[1] in JS_EXT | PY_EXT and SERVES.search(text[:MAX_BYTES]):
                built.append(rel)
            continue
        if kind := _unread(rel, text):
            foreign.setdefault(kind, []).append(rel)
        if posixpath.splitext(rel.lower())[1] not in TEXT_EXT and not ENV_NAME.match(posixpath.basename(rel)):
            continue
        if _bundle(rel, text):
            if SERVES.search(text):
                built.append(rel)
            continue
        texts[rel] = text
    project = _project(texts, git)
    out = Out()
    analyze(project, out)
    if seen is not None:  # for whoever asks the running app afterwards
        seen.append(project)
    for rel, text in texts.items():  # who may start the project's own CI, and with what
        if re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", rel):
            from .surfaces.base import File
            from .surfaces.workflows import own_workflow

            out.findings += own_workflow(File(rel, len(text), b"", text))
    report = Report(target, out.findings)
    for kind, at in sorted(foreign.items()):
        report.incomplete.append(f"{len(at)} {kind} file{'s' if len(at) > 1 else ''} with server code not read, such as {at[0]}: this check reads JavaScript, TypeScript and Python")
    if built and not any(SERVES.search(text) for rel, text in texts.items() if _lang(rel) in ("js", "py")):
        report.incomplete.append(f"the only server code found lies in built or generated files, such as {built[0]}: check the sources it is made from")
    report.stats = {"files": count, "seconds": round(time.monotonic() - started, 2), "checks": len(RULE_IDS)}
    return report


def _git(root: Path) -> dict | None:
    git = programs.git(root)
    if git is None:
        return None
    base = [*git, "-c", "protocol.allow=never", "-C", str(root)]
    env = programs.quiet_env()

    def run(*args: str) -> list[str] | None:
        try:
            res = subprocess.run(base + list(args), capture_output=True, timeout=60, check=False, env=env)
        except (OSError, subprocess.SubprocessError):
            return None
        if res.returncode != 0:
            return None
        return [p for p in res.stdout.decode("utf-8", "replace").replace("\n", "\x00").split("\x00") if p]

    inside = run("rev-parse", "--is-inside-work-tree")
    if not inside or inside[0].strip() != "true":
        return None
    tracked = run("ls-files", "-z")
    untracked = run("ls-files", "-z", "--others", "--exclude-standard")
    history = run("log", "--all", "--relative", "--diff-filter=A", "--name-only", "--format=", "-z", "--",
                  ":(glob)**/.env", ":(glob)**/.env.*", ":(glob)**/*.env")
    if tracked is None:
        return None
    return {"tracked": set(tracked), "untracked": set(untracked or ()), "history": set(history or ())}


def check(target: str | os.PathLike, *, max_seconds: float | None = None, seen: list | None = None) -> Report:
    """Check a local app folder (or one file). Nothing in it is run. seen: a list that is given what was read of the app."""
    started = time.monotonic()
    root = Path(str(target)).expanduser()
    if not root.exists():
        raise FileNotFoundError(str(target))
    files: dict[str, bytes] = {}
    incomplete = []
    if root.is_file():
        files[root.name] = root.read_bytes()
        git = None
    else:
        root = root.resolve()
        git = _git(root)
        stack = [(root, "")]
        while stack:
            directory, prefix = stack.pop()
            try:
                entries = sorted(os.scandir(directory), key=lambda e: e.name)
            except OSError as err:
                incomplete.append(f"{prefix or '.'}: could not list ({err.strerror})")
                continue
            beside = {e.name for e in entries}
            for entry in entries:
                rel = prefix + entry.name
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in SKIP_DIRS and rel not in SKIP_DIRS or entry.name == "vendor" and re.search(r"(?:^|/)(?:app|pages|routes|api|src|server)/", prefix) or entry.name in OUTPUT_DIRS and prefix and rel not in SKIP_DIRS and not beside.intersection(_MANIFESTS):
                        stack.append((Path(entry.path), rel + "/"))
                    continue
                if len(files) >= MAX_FILES:
                    incomplete.append(f"more than {MAX_FILES:,} files; the rest were not checked")
                    stack = []
                    break
                if max_seconds and time.monotonic() - started > max_seconds:
                    incomplete.append(f"time limit of {max_seconds:.0f}s reached")
                    stack = []
                    break
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                    ext = posixpath.splitext(entry.name.lower())[1]
                    if size > MAX_BYTES and ext not in JS_EXT | PY_EXT or size > 8 * MAX_BYTES or (ext not in TEXT_EXT and ext not in OTHER_SERVERS and not ENV_NAME.match(entry.name)):
                        files[rel] = b"\x00"  # counted, not read
                        continue
                    files[rel] = Path(entry.path).read_bytes()
                except OSError as err:
                    incomplete.append(f"{rel}: could not read ({err.strerror})")
    report = check_files(files, target=str(target), git=git, seen=seen)
    report.incomplete = incomplete + report.incomplete
    report.stats["seconds"] = round(time.monotonic() - started, 2)
    return report


def note_for_write(rel: str, content: str) -> str:
    """What an agent is told right after it writes a file with a hole only that file can show; "" when there is none.
    rel is the file's path inside the project: folders above it must not make an app look like test code."""
    rel = str(rel).replace("\\", "/").lstrip("/")
    name = rel.rsplit("/", 1)[-1]
    if _is_test(rel) or _lang(name) not in ("js", "py", "tmpl") or len(content) > MAX_BYTES \
            or _bundle(rel, content):
        return ""
    short = rel
    project = _project({short: content}, None, reach=False)
    out = Out(only=LOCAL_RULES)
    analyze(project, out, local=True)
    found = sorted((f for f in out.findings if rank(f.severity) >= rank("high")), key=lambda f: (f.line, f.rule))
    if not found:
        return ""
    lines = [f"agent-white-hat app check: {short} has {len(found)} security hole(s) an attacker could use. Fix them "
             "now, then carry on:"]
    for f in found[:6]:
        lines.append(f"- {short}:{f.line} {f.rule} {RULES[f.rule].title}: {f.message}. Fix: {RULES[f.rule].fix}")
    if len(found) > 6:
        lines.append(f"- and {len(found) - 6} more; run `pah appsec .` for the whole app.")
    return "\n".join(lines)[:2000]
