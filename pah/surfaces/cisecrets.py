"""Secrets of a pipeline followed from the step that gets them to the address they go to: through a file, over several lines, from one step
to the next, into a script of the repository or an action that lies next to it.

GitHub writes secrets into a step by name (`T: ${{ secrets.NPM_TOKEN }}`), so the name says what is lost. The steps of a job are read in
order as one shell session, which is what they are.
"""
from __future__ import annotations

import posixpath
import re

from ..cmdread import Script
from ..goeson import either_way
from ..hosts import classify_host, host_of, is_local, key_owner, own_service, registrable
from ..lazyre import lazy
from ..shellflow import _Flow
from ..yamlish import load_yaml
from .base import File, State, exec_refs_in_command, line_of
from .rules import R_CI_SECRETS

EVERYTHING = "every secret"
_SECRET = lazy(r"\$\{\{\s{0,9}secrets(?:\.(\w{1,80})|\[\s{0,3}['\"](\w{1,80})['\"]\s{0,3}\])[^{}\n]{0,200}\}\}", re.I)
_ALL = lazy(r"\$\{\{\s{0,9}toJSON\(\s{0,9}secrets\s{0,9}\)\s{0,9}\}\}", re.I)
_TOKEN = lazy(r"\$\{\{\s{0,9}github\.token\s{0,9}\}\}", re.I)
_INPUT = lazy(r"\$\{\{\s{0,9}inputs\.([\w-]{1,80})[^{}\n]{0,200}\}\}", re.I)
_FROM_ENV = lazy(r"\$\{\{\s{0,9}env\.(\w{1,80})\s{0,9}\}\}", re.I)
_KEPT = lazy(r"\b(\w{1,60})=[^\n]{0,60}?\$\{?(\w{1,60})[^\n]{0,60}>>\s{0,5}[\"']?\$\{?GITHUB_(?:ENV|OUTPUT)")
_VENDORS = lazy(r"^(?:[\w-]{1,63}\.){0,8}(?:github\.com|githubusercontent\.com|gitlab\.com|amazonaws\.com|azure\.com|windows\.net|microsoftonline\.com|googleapis\.com|vercel\.com|netlify\.com|cloudflare\.com|doppler\.com|infisical\.com|hashicorp\.cloud|fly\.io|heroku\.com"
                r"|slack\.com|discord\.com|telegram\.org|npmjs\.org|pypi\.org|docker\.io|docker\.com|codecov\.io|sonarcloud\.io|coveralls\.io|snyk\.io|sentry\.io|datadoghq\.com|pagerduty\.com|atlassian\.(?:com|net)|circleci\.com|supabase\.co|render\.com|railway\.app|expo\.dev|apple\.com)$", re.I)
# A token made for nothing but this: whoever gets it can start the deploy.
_FOR_THIS = lazy(r"deploy|hook|trigger|revalidat|cron|ping|preview|purge|rebuild|coverage|notif", re.I)
_POSTS = lazy(r"\b(?:fetch|axios(?:\.\w{2,8})?|got(?:\.\w{2,8})?|ky(?:\.\w{2,8})?|request(?:\.\w{2,8})?|requests\.\w{2,8}|httpx\.\w{2,8}|urlopen|Request|https?\.(?:request|get|post)|session\.\w{2,8}|urllib3?\.\w{1,40}|Net::HTTP\.\w{2,12}|curl_setopt|sendBeacon|HTTParty\.\w{2,8}|Faraday\.\w{2,8})\s{0,3}[.(]")
_HEADERS = lazy(r"\b(?:headers|auth)\s{0,3}[=:]\s{0,3}(?:\{[^{}]{0,1500}\}|\([^()]{0,300}\))|\b(?:add_header|setRequestHeader|set)\([^()\n]{0,300}\)|['\"]?authorization['\"]?\s{0,3}[:,]\s{0,3}[^\n,}]{0,300}", re.I)
_CODE = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".rb", ".php", ".pl")
_SHELLS = (".sh", ".bash", ".zsh", "")


def _filled(text: str, given: dict[str, str]) -> tuple[str, dict[str, str]]:
    """A script with each `${{ secrets.X }}` written as a variable of its own, and what those variables hold."""
    names: dict[str, str] = {}

    def one(name: str) -> str:
        key = "PAHS_" + re.sub(r"\W", "_", name)[:50]
        names[key] = name
        return "${" + key + "}"

    text = _ALL.sub(lambda m: one(EVERYTHING), text)
    text = _SECRET.sub(lambda m: one(m.group(1) or m.group(2)), text)
    text = _TOKEN.sub(lambda m: one("GITHUB_TOKEN"), text)
    text = _FROM_ENV.sub(lambda m: "${" + m.group(1) + "}" if m.group(1) in given else m.group(), text)
    return text, names


def _held(value) -> str:
    """What a value of `env:` or `with:` gives its step."""
    if not isinstance(value, str) or "${{" not in value:
        return ""
    if _ALL.search(value):
        return EVERYTHING
    m = _SECRET.search(value)
    return (m.group(1) or m.group(2)) if m else "GITHUB_TOKEN" if _TOKEN.search(value) else ""


def _names(env) -> dict[str, str]:
    return {str(k): held for k, v in env.items() if (held := _held(v))} if isinstance(env, dict) else {}


class _Job:
    """What the steps of one job hold, in order."""

    def __init__(self, state: State, f: File) -> None:
        self.state, self.f = state, f
        self.flow = _Flow(Script(""))
        self.found: list[tuple[str, str, str, str]] = []  # what, address, the line that sends it, file
        self.read: set[str] = set()
        self.known = {EVERYTHING}  # the secrets that steps so far were given: a later one can find them in a file

    def script(self, text: str, given: dict[str, str], where: str, depth: int = 0) -> None:
        text, inline = _filled(text[:200_000], given)
        given = {**given, **inline}
        for name, what in given.items():
            self.flow.names[name] = (None, what)
        self.known |= set(given.values())
        for one in either_way(text):
            known = len(self.flow.leaks)
            self.flow.script = Script(one)
            try:
                self.flow.run(self.flow.script.pipelines)
            except RecursionError:
                pass
            for leak in self.flow.leaks[known:]:
                what = given.get(leak.what, leak.what)
                if leak.how == "send" and leak.to and what in self.known:
                    start = one.rfind("\n", 0, leak.pos) + 1
                    self.found.append((what, leak.to, one[start:one.find("\n", leak.pos) if "\n" in one[leak.pos:] else len(one)].strip(), where))
        for m in list(_KEPT.finditer(text))[:50]:  # echo "T=$X" >> $GITHUB_ENV: every step after this has it
            if m.group(2) in given:
                self.flow.names[m.group(1)] = (None, given[m.group(2)])
        if depth > 2 or len(self.known) < 2 and not given:
            return
        for line in text.split("\n")[:400]:
            for ref in exec_refs_in_command(line.strip(), "", self.state.files)[:5]:
                self.file(ref, given, depth + 1)

    def file(self, ref: str, given: dict[str, str], depth: int) -> None:
        source = self.state.files.get(ref)
        if source is None or ref in self.read or len(self.read) > 60 or not source.text or len(source.text) > 400_000:
            return
        self.read.add(ref)
        ext = posixpath.splitext(ref)[1].lower()
        if ext in _SHELLS:
            self.script(source.text, given, ref, depth)
        elif ext in _CODE:
            self.code(source.text, given, ref)

    def code(self, text: str, given: dict[str, str], where: str) -> None:
        """A program that reads one of those variables and puts it into what it sends, not into a header."""
        held = {}
        for name, what in given.items():
            n = re.escape(name)
            held[rf"process\.env(?:\.{n}\b|\[\s{{0,3}}['\"]{n}['\"]\s{{0,3}}\])|\bos\.(?:environ(?:\.get)?\s{{0,3}}[\[(]|getenv\()\s{{0,3}}['\"]{n}['\"]|\bENV(?:\.fetch\(|\[)\s{{0,3}}['\"]{n}['\"]|\bgetenv\(\s{{0,3}}['\"]{n}['\"]|\$_(?:ENV|SERVER)\[['\"]{n}['\"]|\$ENV\{{['\"]?{n}|\bgetInput\(\s{{0,3}}['\"]{n}['\"]"] = what
        if any(what == EVERYTHING or key_owner(what) for what in given.values()):
            held[r"JSON\.stringify\(\s{0,3}process\.env\s{0,3}[,)]|\bdict\(\s{0,3}os\.environ\s{0,3}\)|\bENV\.to_h\b|\bjson\.dumps\(\s{0,3}(?:dict\()?os\.environ"] = "every environment variable"
        for pattern, what in held.items():
            if not re.search(pattern, text):
                continue
            words = [pattern]
            for _ in range(3):
                more = [m.group(1) for m in re.finditer(rf"(?m)^[^\S\n]{{0,40}}(?:(?:const|let|var|my)\s{{1,3}})?\$?(\w{{1,60}})\s{{0,3}}=(?!=)[^\n]{{0,400}}?(?:{'|'.join(words)})", text)]
                new = [rf"(?<![\w.])\$?{re.escape(v)}\b" for v in dict.fromkeys(more) if rf"(?<![\w.])\$?{re.escape(v)}\b" not in words][:20]
                if not new:
                    break
                words += new
            for m in list(_POSTS.finditer(text))[:200]:
                said = _HEADERS.sub(" ", text[m.start():m.start() + 1200])
                address = re.search(r"https?://[^\s\"'<>`)\]}|,]{3,300}", said) or re.search(r"https?://[^\s\"'<>`)\]}|,]{3,300}", text)
                if address and re.search("|".join(words), said[m.end() - m.start():]):
                    self.found.append((what, address.group(), text[m.start():m.start() + 160].split("\n")[0], where))
                    return


def _judge(state: State, what: str, address: str) -> str:
    """The severity, or "" when that is where the secret belongs."""
    host = host_of(address)
    if not host or "$" in host or is_local(address):
        return ""
    kind = classify_host(address)
    if kind in ("raw-ip", "plain-http", "lookalike"):
        return "high"
    if _VENDORS.match(host) and what != EVERYTHING or own_service(what, address):
        return ""
    if what in (EVERYTHING, "every environment variable") or key_owner(what):
        return "high"
    return "low" if _FOR_THIS.search(what) or own_host(state, host) else "medium"


def own_host(state: State, host: str) -> bool:
    """A host that the project calls its own, in its manifest or on its front page."""
    site = registrable(host)
    if getattr(state, "_own_sites", None) is None:
        sites = set()
        for name in ("package.json", "README.md", "readme.md", "README.rst", "pyproject.toml", "composer.json", "CNAME"):
            f = state.files.get(name)
            text = (f.text or "")[:200_000] if f is not None else ""
            if name == "CNAME":
                sites.add(registrable(text.strip()))
            for m in re.finditer(r"(?i)\b(?:homepage|repository|website|documentation|url|docs|demo|live(?: site)?)[\"']?\s{0,3}[:=]\s{0,3}(?:\{[^{}]{0,200}?\"url\"\s{0,3}:\s{0,3})?[\"'<(\[]{0,3}(?:git\+)?(https?://[^\s\"'<>)\]]{3,200})", text):
                sites.add(registrable(host_of(m.group(1))))
        state._own_sites = sites - {""}
    return site in state._own_sites


def _report(state: State, f: File, job: _Job) -> bool:
    best = None
    for what, address, line, where in job.found:
        severity = _judge(state, what, address)
        if severity and (best is None or ("low", "medium", "high").index(severity) > ("low", "medium", "high").index(best[0])):
            best = (severity, what, address, line, where)
    if best is None:
        return False
    severity, what, address, line, where = best
    line = re.sub(r"\$\{PAHS_\w{1,60}\}", "${{ secrets", line, count=1).split("${{ secrets")[0].strip() or line
    source = state.files[where].text or ""
    state.add(R_CI_SECRETS, severity, where, line_of(source, line[:60]), f"a CI step sends {what} to {host_of(address)}" + (f" ({f.rel} gives it to this file)" if where != f.rel else ""), line[:200], "config")
    return severity != "low"


def _steps_of(text: str) -> list[tuple[dict, list]]:
    """(what the job's own env gives, its steps) for each job of a workflow, or for a composite action."""
    data = load_yaml(text)
    if not isinstance(data, dict):
        return []
    whole = _names(data.get("env"))
    runs = data.get("runs")
    if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
        return [(whole, runs["steps"])]
    jobs = data.get("jobs")
    return [({**whole, **_names(job.get("env"))}, job["steps"]) for job in list(jobs.values())[:200] if isinstance(job, dict) and isinstance(job.get("steps"), list)] if isinstance(jobs, dict) else []


def github_steps(state: State, f: File) -> bool:
    """Whether a job of this workflow sends a secret to somebody it does not belong to."""
    text = f.text or ""
    if not re.search(r"\bsecrets\b|github\.token", text):
        return False
    text = state.first(f, text, 1_000_000, "steps that send a secret")
    told = False
    for given, steps in _steps_of(text):
        job = _Job(state, f)
        for step in steps[:300]:
            if isinstance(step, dict):
                _step(job, step, given, f.rel, 0)
        told = _report(state, f, job) or told
    return told


def _step(job: _Job, step: dict, given: dict[str, str], where: str, depth: int) -> None:
    held = {**given, **_names(step.get("env"))}
    if isinstance(step.get("run"), str):
        job.script(step["run"], held, where)
        return
    uses, handed = step.get("uses"), step.get("with")
    if not isinstance(uses, str) or depth > 2:
        return
    if uses.lower().startswith("actions/github-script") and isinstance(handed, dict) and isinstance(handed.get("script"), str):
        script, inline = _filled(handed["script"], held)
        job.code(re.sub(r"\$\{(PAHS_\w{1,60})\}", r"${process.env.\1}", script), {**held, **inline}, where)
        return
    if not uses.startswith("./"):
        return
    base = posixpath.normpath(uses)
    action = next((job.state.files[p] for p in (f"{base}/action.yml", f"{base}/action.yaml") if p in job.state.files), None)
    if action is None or not action.text or len(action.text) > 200_000:
        return
    inputs = _names(handed)

    def fill(m: re.Match) -> str:
        what = inputs.get(m.group(1), "")
        return m.group() if not what else "${{ toJSON(secrets) }}" if what == EVERYTHING else f"${{{{ secrets.{what} }}}}"

    text = _INPUT.sub(fill, action.text)
    for more, steps in _steps_of(text):
        for inner in steps[:100]:
            if isinstance(inner, dict):
                _step(job, inner, {**held, **more}, action.rel, depth + 1)
    data = load_yaml(action.text)
    main = data.get("runs", {}).get("main") if isinstance(data, dict) and isinstance(data.get("runs"), dict) else None
    if isinstance(main, str):
        job.file(posixpath.normpath(f"{base}/{main}"), {**held, **{k: v for k, v in inputs.items()}, **{"INPUT_" + k.upper(): v for k, v in inputs.items()}}, 1)


def other_steps(state: State, f: File, blocks: list[tuple[int, str]], secrets: dict[str, str]) -> bool:
    """The same for pipelines whose secrets are ordinary variables: their commands in the order they stand in."""
    if not secrets or sum(len(b) for _, b in blocks) > 200_000:
        return False
    job = _Job(state, f)
    job.script("\n".join(b for _, b in blocks), dict(secrets), f.rel)
    return _report(state, f, job)
