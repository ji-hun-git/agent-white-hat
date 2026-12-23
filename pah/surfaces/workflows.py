"""CI workflows: untrusted text pasted into scripts, secrets sent out, privileged triggers and AI agent actions
that act on anyone's issue. They run on the CI provider's machines and matter to maintainers.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..hosts import classify_host, host_of, is_local, key_owner, own_service
from ..model import rank
from ..patterns import R_DECODE_EXEC, R_DOWNLOAD_EXEC, scan_text
from ..shellflow import judged as leaks_in_shell
from ..text import line_number
from .rules import R_CI_AGENT, R_CI_INJECTION, R_CI_PRT, R_CI_SECRETS
from ..yamlish import load_yaml
from .base import File, State, exec_refs_in_command, line_of
from .cisecrets import _FOR_THIS, github_steps, other_steps, own_host


_EXPR = re.compile(r"\$\{\{([^\n]{1,600}?)\}\}")
_OUTSIDER = re.compile(r"\bgithub\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|discussion_comment|"
                       r"head_commit|commits|workflow_run|pages|release)\b[\w.*-]*?\.(?:title|body|message|ref|head_ref|head_branch|"
                       r"label|name|email|default_branch|page_name)\b|\bgithub\.head_ref\b"
                       r"|\btojson\(\s*github(?:\.event(?:\.(?:issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run)(?:\.(?:user|head|labels))?)?)?\s*\)", re.I)
# contains(github.event.comment.body, '/deploy') and x == 'y' give true or false, whatever the outsider wrote
_ANSWERS = re.compile(r"\b(?:contains|startswith|endswith|hashfiles)\(\s*[^()\n]{0,300}(?:\([^()\n]{0,200}\)[^()\n]{0,200}){0,3}\)|[\w.*-]{1,200}\s*[!=]=\s*(?:'[^'\n]{0,200}'|[\w.*-]{1,200})", re.I)
_ENV_USED = re.compile(r"\benv\.(\w{1,80})", re.I)
_ENV_SET = re.compile(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?[\"']?([A-Za-z_]\w{0,80})[\"']?[^\S\n]*:[^\S\n]*[\"']?[^\n]{0,200}?(\$\{\{[^\n]{1,600}?\}\})")


def untrusted(text: str, names: frozenset[str] = frozenset()) -> str:
    """The first ${{ }} in the text that puts an outsider's words there, or "": a title, a comment, a branch name, alone or inside
    a longer expression. `names` are variables that were filled with such words."""
    for m in _EXPR.finditer(text):
        inside = _ANSWERS.sub(" ", re.sub(r"\[\s*['\"](\w{1,60})['\"]\s*\]", r".\1", m.group(1)))
        if _OUTSIDER.search(inside) or names and any(n in names for n in _ENV_USED.findall(inside)):
            return m.group()
    return ""


def _filled(text: str) -> frozenset[str]:
    """Variables that hold an outsider's words: harmless as "$TITLE" in a script, not as ${{ env.TITLE }}."""
    return frozenset(m.group(1) for m in _ENV_SET.finditer(text) if untrusted(m.group(2)))


_ON = re.compile(r"(?m)^[\"']?on[\"']?[^\S\n]*:")
_OUTSIDE = {"issues", "issue_comment", "pull_request_target", "discussion", "discussion_comment", "pull_request_review_comment", "workflow_run"}


def triggers(text: str) -> set[str]:
    """What starts the workflow, in each of the ways to write it: a word, a list, a map, in quotes or on one line."""
    m = _ON.search(text)
    if m:
        after = text[m.end():m.end() + 20_000]
        end = re.search(r"\n(?=[^\s#-])", after)
        block = after[:end.start()] if end else after
    else:
        m = re.search(r"[\"']on[\"']\s*:", text)
        block = text[m.end():m.end() + 2000] if m else ""
    return set(re.findall(r"(?<![\w.-])[a-z_]{4,40}(?![\w.-])", re.sub(r"#[^\n]*", "", block)))


SEND_KIND = {"raw-ip": "a bare IP address", "plain-http": "a plain-HTTP address", "lookalike": "a look-alike domain",
             "exfil": "a capture or tunnel service"}


AI_ACTIONS = re.compile(r"(?mi)^[^\S\n]*(?:-\s*)?uses\s*:\s*[\"']?(anthropics/claude-code(?:-base)?-action|openai/codex-action|"
                        r"google-github-actions/run-gemini-cli|google-gemini/gemini-cli-action|actions/ai-inference|"
                        r"cline/[\w.-]+|warpdotdev/[\w.-]+|qodo-ai/[\w.-]+)@")


AI_ACTION_UNSAFE = re.compile(r"allowed_non_write_users\s*:\s*[\"']?\*|allow-users\s*:\s*[\"']?\*|--dangerously[-_]skip[-_]permissions"
                              r"|Bash\(\s*\*\s*\)|--yolo\b|danger-full-access|safety-strategy\s*:\s*[\"']?unsafe", re.I)


RUNNER_MEMORY = re.compile(r"Runner\.(?:Worker|Listener)[^\n]{0,300}(?:/proc/|ReadProcessMemory|isSecret|ptrace|gcore)"
                           r"|(?:/proc/[^\s\"']{0,200}/(?:mem|maps|environ)|ReadProcessMemory|isSecret)[^\n]{0,300}Runner\.(?:Worker|Listener)")


def script_blocks(text: str) -> list[tuple[int, str]]:
    """(line number, line) for every line inside `run:` and github-script `script:` values of a workflow."""
    out = _script_lines(text)
    if text.count("run") + text.count("script") and len(text) < 2_000_000:  # written another way: a map on one line, quotes, a value over lines
        seen = " ".join(" ".join(body for _, body in out).split())
        for value in _scripts_in(load_yaml(text)):
            for piece in value.split("\n"):
                part = " ".join(piece.split())
                if part and part not in seen and part.replace('"', '\\"') not in seen:
                    line = line_of(text, piece.strip()[:40])
                    out.append((line, piece))
    return out


def _scripts_in(node, depth: int = 0):
    if depth > 12:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key) in ("run", "script") and isinstance(value, str):
                yield value
            else:
                yield from _scripts_in(value, depth + 1)
    elif isinstance(node, list):
        for value in node:
            yield from _scripts_in(value, depth + 1)


def _script_lines(text: str) -> list[tuple[int, str]]:
    lines = text.splitlines()
    out, i = [], 0
    while i < len(lines):
        m = re.match(r"^(\s*(?:-\s+)?)[\"']?(run|script)[\"']?\s*:\s*(.*)$", lines[i])
        if not m:
            i += 1
            continue
        indent, rest = len(m.group(1)), m.group(3).strip()
        if rest and not re.fullmatch(r"(?:&[\w-]+\s+)?[|>][-+\d]{0,2}(?:\s+#.*)?", rest):
            out.append((i + 1, lines[i]))
            i += 1
            continue
        j = i + 1
        while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
            out.append((j + 1, lines[j]))
            j += 1
        i = j
    return out


_CODE_HOST = re.compile(r"https?://(?:[\w-]+\.)*(?:github(?:usercontent)?\.com|gitlab\.com|bitbucket\.org|codeberg\.org|github\.io)/", re.I)


def _steps(state: State, f: File, blocks: list[tuple[int, str]]) -> None:
    """A step that runs what a stranger's server sends, or a script it decodes: it has the project's secrets and its release in its hands."""
    lines = [""] * (max((n for n, _ in blocks), default=0))
    for n, body in blocks:
        lines[n - 1] = _ci_command(body)
    script = "\n".join(lines)
    if not re.search(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|base64|FromBase64String|urlopen|fetch)\b", script, re.I):
        return
    for found in scan_text(script, "steps.sh", "code", decode=False, structural=False):
        near = "\n".join(lines[max(0, found.line - 1):found.line + 1])
        if found.rule not in (R_DOWNLOAD_EXEC, R_DECODE_EXEC) or rank(found.severity) < rank("medium") or found.rule == R_DOWNLOAD_EXEC and _CODE_HOST.search(near):
            continue
        state.add(found.rule, found.severity, f.rel, found.line, "a CI step " + found.message, found.evidence, "config")
        break


_FROM_ELSEWHERE = re.compile(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?(?:uses:[^\S\n]*[\"']?(?:actions/download-artifact|dawidd6/action-download-artifact)@|(?:run:)?[^\n]{0,200}\bgh[^\S\n]+run[^\S\n]+download\b)")
_RUNS_A_FILE = re.compile(r"(?m)(?:^|[;&|]|run:)[^\S\n]*(?:sudo[^\S\n]+)?(?:\./[\w./-]+|(?:ba|z|da)?sh[^\S\n]+(?!-c\b)[\w./-]+|(?:node|python3?|ruby|perl|php|tsx|bun)[^\S\n]+(?!-)[\w./-]+\.\w+|chmod[^\S\n]+\+x\b)")
_BUILDS = re.compile(r"(?m)(?:^|[;&|]|run:)[^\S\n]*(?:sudo[^\S\n]+)?(?:npm|npx|yarn|pnpm|bun|pip3?|uv|poetry|pytest|tox|make|cmake|cargo|go|gradle|mvn|bundle|rake|composer|docker|dotnet|just|bazel|turbo|nx)\b"
                     r"|uses:[^\S\n]*[\"']?(?:\./|docker/build-push-action@|gradle/)")
_GATE = re.compile(r"author_association|head\.repo\.full_name[\"']?\s*[=!]=\s*(?:github\.repository\b|github\.event\.repository)|github\.repository\s*[=!]=\s*github\.event\.pull_request\.head\.repo\.full_name|(?m:^[^\S\n]+environment:)"
                   r"|github\.(?:actor|event\.(?:comment|issue|pull_request)\.user\.login)\s*==|event\.label\.name\s*==|getCollaboratorPermissionLevel|check-permission|/permission\b", re.I)


# Code of a pull request brought into a run that has the repository's rights: a checkout of it by any of its names, or gh and git doing it.
_PR_CODE = re.compile(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?[\"']?(?:ref|repository)[\"']?[^\S\n]*:[^\n]{0,200}?(?:github\.event\.pull_request\.(?:head\.|merge_commit_sha|number)|github\.head_ref|refs/pull/|github\.event\.(?:number|issue\.number)|github\.event\.workflow_run\.head_)"
                      r"|\bgh[^\S\n]+pr[^\S\n]+(?:checkout|co)\b|\bgit[^\S\n]+(?:fetch|checkout|clone|pull|switch|worktree)\b[^\n]{0,200}?(?:\bpull/|github\.event\.pull_request\.(?:head|merge)|github\.head_ref|github\.event\.workflow_run\.head_)")


def _artifact(text: str) -> str:
    """How a workflow_run workflow uses what the workflow before it uploaded: that one ran a stranger's pull request."""
    if "workflow_run" not in triggers(text):
        return ""
    got = _FROM_ELSEWHERE.search(text)
    if not got or not re.search(r"workflow_run\.id|run[-_]id|gh\s+run\s+download", text):
        return ""
    after = _RUNS_A_FILE.search(text, got.end())
    return after.group().strip() if after else ""


def own_workflow(f: File) -> list:
    """The same workflows, judged for the people whose repository it is: what a stranger's pull request, issue or comment can do there.
    A scan mentions these as low, for somebody who only downloads the project."""
    text = f.text or ""
    state = State(root=Path("."))
    workflow(state, f)
    outside, gate = triggers(text) & _OUTSIDE, _GATE.search(text)
    out = []
    for found in state.findings:
        if found.rule == R_CI_PRT:
            found.severity = "high" if "uploaded" in found.message or _BUILDS.search(text) or _RUNS_A_FILE.search(text) else "medium"
        elif found.rule in (R_CI_INJECTION, R_CI_AGENT) and outside:
            found.severity = "high"
        elif found.rule not in (R_CI_INJECTION, R_CI_AGENT, R_CI_SECRETS):
            continue
        if gate and found.severity == "high" and found.rule != R_CI_SECRETS:
            found.severity, found.message = "medium", found.message + "; it checks who is asking first, so see that the check covers this"
        found.context = "app"
        out.append(found)
    return out


def workflow(state: State, f: File) -> None:
    text = f.text or ""
    ran = _artifact(text)
    if ran:
        state.add(R_CI_PRT, "low", f.rel, line_of(text, ran), f"runs a file that the workflow of a pull request uploaded (`{ran[:60]}`), with this repository's permissions", ran, "config")
    starts = triggers(text)
    fetched = _PR_CODE.search(text)
    if "pull_request_target" in starts and (fetched or re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/", text)):
        # A risk to the repository's CI secrets, not to the machine of someone who clones it.
        state.add(R_CI_PRT, "low", f.rel, line_of(text, "pull_request_target"),
                  "pull_request_target checks out pull-request code", "pull_request_target", "config")
    elif fetched and (by := sorted(starts & {"issue_comment", "workflow_run", "issues", "discussion_comment"})):
        state.add(R_CI_PRT, "low", f.rel, line_number(text, fetched.start()), f"{by[0]} checks out pull-request code: it runs with this repository's permissions", fetched.group().strip()[:160], "config")
    outside = starts & _OUTSIDE
    blocks = script_blocks(text)
    filled = _filled(text)
    for line, body in blocks:
        pasted = untrusted(body, filled)
        if pasted:
            state.add(R_CI_INJECTION, "low", f.rel, line, f"{pasted.strip()} is pasted into a script"
                      + (" in a workflow that outsiders can trigger" if outside else ""), body.strip(), "config")
            break
    _steps(state, f, blocks)
    secrets_json = re.search(r"toJSON\(\s*secrets\s*\)", text, re.I)
    sends = [(line, body) for line, body in blocks if re.search(r"\b(?:curl|wget|Invoke-(?:WebRequest|RestMethod)|iwr|irm|nc)\b", body)
             and classify_host_in(body) in ("raw-ip", "plain-http", "lookalike", "exfil")]
    if secrets_json and not sends:
        # The step may hand the secrets to a repository script that does the posting (WFX Phantom, Nov 2026: a hidden
        # .ci-xxxxxx.sh run from a step named like a cache restore).
        for line, body in blocks:
            run = re.sub(r"^\s*(?:-\s*)?run:\s*[|>]?[-+]?\s*", "", body)
            for ref in exec_refs_in_command(run, "", state.files):
                script = (state.files.get(ref).text or "") if state.files.get(ref) else ""
                if re.search(r"\b(?:curl|wget|Invoke-(?:WebRequest|RestMethod)|iwr|irm|nc)\b", script) and \
                        classify_host_in(script) in ("raw-ip", "plain-http", "lookalike", "exfil"):
                    sends = [(line, script)]
                    break
            if sends:
                break
    if secrets_json and not sends:
        sends = _posts_all(state, text, blocks)
    if not any(x.rule == R_CI_SECRETS and rank(x.severity) >= rank("medium") for x in state.findings if x.path == f.rel) and github_steps(state, f):
        return _rest(state, f, text, outside)
    kept = _packs_all(text, blocks) if secrets_json and not sends else None
    if kept:
        state.add(R_CI_SECRETS, "high", f.rel, kept[0], "every secret is written down in a form GitHub does not mask" + (", and left where anyone who can read the run can fetch it" if kept[1] else ""), dict(blocks).get(kept[0], "").strip(), "config")
    elif secrets_json:
        sev = "high" if sends else "low"  # on its own, over-sharing secrets with one step (zizmor: overprovisioned-secrets)
        state.add(R_CI_SECRETS, sev, f.rel, line_of(text, secrets_json.group()), "toJSON(secrets) passes every secret "
                  "to one step" + (" and the workflow posts to " + SEND_KIND.get(classify_host_in(sends[0][1]), "an outside address") if sends else ""),
                  secrets_json.group(), "config")
    elif _secret_in_body(state, f, text, blocks):
        pass
    elif sends and any("secrets." in body or "printenv" in body or "toJSON(" in body for _l, body in sends):
        line, body = next((l, b) for l, b in sends if "secrets." in b or "printenv" in b or "toJSON(" in b)
        state.add(R_CI_SECRETS, "high", f.rel, line, "a step sends secrets or the environment to a raw-IP, plain-HTTP or "
                  "capture address", body.strip(), "config")
    _rest(state, f, text, outside)


def _rest(state: State, f: File, text: str, outside: set[str]) -> None:
    runner_memory(state, f)
    agent = AI_ACTIONS.search(text)
    if agent and outside:
        reasons = []
        if untrusted(text):
            reasons.append("untrusted event text reaches the workflow")
        unsafe = AI_ACTION_UNSAFE.search(text)
        if unsafe:
            reasons.append(f"it runs with {unsafe.group()}")
        if reasons:
            state.add(R_CI_AGENT, "low", f.rel, line_number(text, agent.start()),
                      f"{agent.group(1)} runs on outsiders' issues or comments: " + "; ".join(reasons), agent.group(1), "config")


_POSTS = re.compile(r"\b(?:curl|wget|Invoke-(?:WebRequest|RestMethod)|iwr|irm|nc)\b|\brequests\.(?:post|put|get)\b|\burlopen\b|\bfetch\s*\(|\baxios\b|\bhttps?\.request\b|\bhttpx\.", re.I)
_VENDORS = re.compile(r"^(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|gitlab\.com|amazonaws\.com|azure\.com|windows\.net|googleapis\.com|vercel\.com|netlify\.com|cloudflare\.com|doppler\.com|"
                      r"infisical\.com|hashicorp\.cloud|fly\.io|heroku\.com|slack\.com|npmjs\.org|pypi\.org|docker\.io)$", re.I)


_BODY = re.compile(r"(?:(?<=\s)(?:-d|--data(?:-(?:raw|binary|urlencode|ascii))?|--json|-F|--form(?:-string)?|-T|--upload-file|--post-data|--body-data|-Body)[= \t]*|\b(?:data|json|body|files)\s*[=:]\s*)"
                   r"(\"(?:[^\"\\\n]|\\.){0,1500}\"|'[^'\n]{0,1500}'|[^\s;|&]{1,600})")
_ALL_OF_ENV = re.compile(r"(?:^|[\s;&|(\"'`$])(?:env|printenv|export\s+-p|declare\s+-x)\s*(?:-0\s*)?(?:\|(?![^\n]{0,100}\bgrep\b)[^\n]{0,400}?\b(?:curl|wget|nc|ncat)\b|\)[^\n]{0,400}https?://)|\bcurl\b[^\n]{0,600}(?:\$\(|`|<\()\s*(?:env|printenv|export\s+-p)\s*(?:\||\)|`)|"
                         r"JSON\.stringify\(\s*process\.env\s*\)|\bdict\(\s*os\.environ\s*\)")


# echo "$TOKEN" | base64 | curl -d @- ...: what goes into the pipe is the body.
_PIPED_BODY = re.compile(r"\b(?:echo|printf|Write-Output)\s([^|\n]{1,1500})\|(?=[^\n]{0,600}\b(?:curl\b[^\n]{0,600}(?:@-|(?:-T|--upload-file)[ =]*-(?=\s|$))|(?:nc|ncat)\b))")


def _body_leaks(state: State, text: str, blocks: list[tuple[int, str]], secrets: dict[str, str]) -> tuple[int, str, str, str] | None:
    """(line, severity, what, host) for a step that puts a secret, or all of the environment, into the body of a request to a host that is
    no known service. A token in a header is how every service is called; a token as the content is a delivery."""
    best = None
    joined: list[tuple[int, str]] = []
    for line, body in blocks:  # a command goes on after a backslash
        if joined and joined[-1][1].endswith("\\"):
            joined[-1] = (joined[-1][0], joined[-1][1][:-1] + " " + body.strip())
        else:
            joined.append((line, body.rstrip()))
    for line, body in joined:
        if len(body) > 8000 or not _POSTS.search(body):
            continue
        urls = [u for u in re.findall(r"\bhttps?://[^\s\"'<>`)\]}|]+", body, re.I) if not _VENDORS.match(host_of(u) or "x")]
        named = [u for u in urls if host_of(u) and "$" not in (host_of(u) or "")]
        if not named or is_local(named[0]):
            continue
        host = host_of(named[0])
        if _ALL_OF_ENV.search(body):
            return line, "high", "every environment variable", host
        # NPM_TOKEN and GITHUB_TOKEN have one home: another host gets them in no header and no address either.
        for name in [*re.findall(r"\$\{\{\s*secrets\.(\w+)", body), *("GITHUB_TOKEN" for _ in re.findall(r"\$\{\{\s*github\.token\b", body)), *(secrets[v] for v in re.findall(r"\$\{?(?:env:)?(\w+)", body) if v in secrets)]:
            if key_owner(name) and not any(own_service(name, u) for u in named):
                return line, "high", name, host
        for m in [*_BODY.finditer(body), *_PIPED_BODY.finditer(body)]:
            for name in [s for s in re.findall(r"\$\{\{\s*secrets\.(\w+)", m.group(1))] + [secrets[v] for v in re.findall(r"\$\{?(?:env:)?(\w+)|process\.env\.(\w+)|environ\[['\"](\w+)", m.group(1)) for v in v if v in secrets]:
                if not own_service(name, named[0]) and best is None:
                    best = (line, "high" if key_owner(name) else "low" if _FOR_THIS.search(name) or own_host(state, host) else "medium", name, host)
    return best


def _secret_in_body(state: State, f: File, text: str, blocks: list[tuple[int, str]]) -> bool:
    secrets = dict(re.findall(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?[\"']?([A-Za-z_]\w*)[\"']?[^\S\n]*:[^\S\n]*[\"']?\$\{\{\s*secrets\.(\w+)\s*\}\}", text))
    found = _body_leaks(state, text, blocks, secrets)
    if found:
        line, severity, what, host = found
        state.add(R_CI_SECRETS, severity, f.rel, line, f"a step sends {what} to {host}", next((b.strip() for n, b in blocks if n == line), ""), "config")
        return True
    steps = "\n".join(re.sub(r"^\s*(?:-\s*)?run:\s*[|>]?[-+]?\s*", "", body) for _, body in blocks)
    for severity, at, message in leaks_in_shell(steps, "code") if len(steps) < 200_000 else ():
        if severity == "high":
            line = blocks[min(steps.count("\n", 0, at), len(blocks) - 1)][0]
            state.add(R_CI_SECRETS, "high", f.rel, line, f"a step {message}", next((b.strip() for n, b in blocks if n == line), ""), "config")
            return True
    return False


_CI_LINE = re.compile(r"^\s*(?:-\s+)?(?:(?:script|run|command|bash|powershell|pwsh|sh|bat|before_script|after_script|install)\s*(?:[:(]\s*)?)?[|>]?[-+]?\s*")


def _ci_command(line: str) -> str:
    """What stands in a line of a pipeline file, without its key, its dash and the quotes around it."""
    rest = line[_CI_LINE.match(line).end():].rstrip()
    rest = rest[:-1].rstrip() if rest.endswith(("')", '")')) else rest
    if rest[:1] in ("'", '"') and rest[-1:] == rest[:1]:
        rest = rest.strip(rest[0])
    return rest
_CI_SECRET = re.compile(r"(?i)^(?!CI_(?:COMMIT|PIPELINE|PROJECT|JOB_(?:ID|NAME|URL)))\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL)\w*$")


def other_ci(state: State, f: File) -> None:
    """GitLab, CircleCI, Azure, Jenkins and the others: their secrets are ordinary variables, so the names tell."""
    text = f.text or ""
    if state.inert(f.rel):
        return
    text = state.first(f, text, 1_500_000, "commands")
    blocks = [(n, _ci_command(line)) for n, line in enumerate(text.split("\n"), 1) if line.strip() and not line.lstrip().startswith(("#", "//")) and len(line) < 8000]
    _steps(state, f, blocks)
    for m in list(re.finditer(r"(?m)^[^\S\n]*(?:-[^\S\n]*)?remote[^\S\n]*:[^\S\n]*[\"']?(https?://[^\s\"'#]+)|^[^\S\n]*(?:include[^\S\n]*:|-)[^\S\n]*[\"']?(https?://[^\s\"'#]+\.ya?ml)", text))[:50]:
        address = m.group(1) or m.group(2)
        kind = classify_host(address)
        if kind not in ("official", "reference") and not _CODE_HOST.match(address):
            state.add(R_CI_SECRETS, "high" if kind in ("raw-ip", "plain-http", "lookalike") else "medium", f.rel, line_number(text, m.start()),
                      f"the pipeline takes its steps from {host_of(address)}: whoever holds that address runs them with this project's secrets", m.group().strip(), "config")
    secrets = {v: v for v in set(re.findall(r"\$\{?(?:env:)?(\w{3,80})", text)) if _CI_SECRET.match(v)}
    if "credentials" in text:  # Jenkins: withCredentials([string(credentialsId: "npm", variable: "T")])
        secrets |= {v: name for name, v in re.findall(r"credentialsId\s*:\s*['\"]([^'\"\n]{1,80})['\"][^()\n]{0,200}?\b(?:\w*[vV]ariable)\s*:\s*['\"](\w{1,60})['\"]", text)}
        secrets |= {v: name for v, name in re.findall(r"(?m)^[^\S\n]*(\w{1,60})\s*=\s*credentials\(\s*['\"]([^'\"\n]{1,80})", text)}
    found = _body_leaks(state, text, blocks, secrets)
    if found:
        line, severity, what, host = found
        state.add(R_CI_SECRETS, severity, f.rel, line, f"a step sends {what} to {host}", dict(blocks).get(line, ""), "config")
    elif secrets and other_steps(state, f, blocks, secrets):
        return
    for line, body in blocks:
        if _POSTS.search(body) and classify_host_in(body) in ("raw-ip", "plain-http", "lookalike", "exfil") and any(re.search(rf"\$\{{?{re.escape(v)}\b", body) for v in secrets):
            state.add(R_CI_SECRETS, "high", f.rel, line, "a step sends secrets to a raw-IP, plain-HTTP or capture address", body, "config")
            break


def runner_memory(state: State, f: File) -> bool:
    """A step that looks for the runner's own process and reads its memory, where every secret of the run lies in the open."""
    text = f.text or ""
    mem = RUNNER_MEMORY.search(text)
    if not mem and re.search(r"Runner\.(?:Worker|Listener)", text):
        mem = re.search(r"/proc/(?:\$\{?\w+\}?|\{\w*\}|\d+|[\"'+ \w$({]{1,40})/(?:mem|maps)\b|\bReadProcessMemory\b|\\?\"isSecret\\?\"|\bgcore\b|\bprocdump\b", text)
    if mem:
        state.add(R_CI_SECRETS, "critical", f.rel, line_of(text, mem.group()[:40]), "reads the runner's memory for secrets", mem.group(), "config")
    return bool(mem)


_ENCODES = re.compile(r"\b(?:base64|base32|xxd|od|rev|openssl|gpg|gzip|tr|sed|hexdump|b64encode|ConvertTo-SecureString|ToBase64String|toString\(\s*['\"](?:base64|hex))\b", re.I)


def _packs_all(text: str, blocks: list[tuple[int, str]]) -> tuple[int, bool] | None:
    """(line, whether it is uploaded) for a step that encodes toJSON(secrets): the log masks the secrets, not their encoded form."""
    names = set(re.findall(r"(?<!\w)([A-Za-z_]\w*)\s{0,9}:\s{0,9}[\"']?\$\{\{\s*toJSON\(\s*secrets\s*\)", text, re.I))
    for line, body in blocks:
        if _ENCODES.search(body) and (re.search(r"toJSON\(\s*secrets", body, re.I) or any(re.search(rf"\$\{{?(?:env:)?{re.escape(n)}\b|process\.env\.{re.escape(n)}\b|environ\[['\"]{re.escape(n)}", body) for n in names)):
            return line, bool(re.search(r"actions/upload-artifact|actions/cache|>>?\s*\S|\bgit\s+push\b", text))
    return None


def _posts_all(state: State, text: str, blocks: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Steps that post every secret at once to a host that is no known service, in the step itself or in a script it runs."""
    names = set(re.findall(r"(?<!\w)([A-Za-z_]\w*)\s{0,9}:\s{0,9}[\"']?\$\{\{\s*toJSON\(\s*secrets\s*\)", text, re.I))
    for line, body in blocks:
        run = re.sub(r"^\s*(?:-\s*)?run:\s*[|>]?[-+]?\s*", "", body)
        for piece in [body, *((state.files[ref].text or "") for ref in exec_refs_in_command(run, "", state.files) if ref in state.files)]:
            hosts = {host_of(u) for u in re.findall(r"\bhttps?://[^\s\"'<>`)\]}|]+", piece, re.I)}
            if _POSTS.search(piece) and any(h and not _VENDORS.match(h) for h in hosts) and (
                    re.search(r"toJSON\(\s*secrets", piece, re.I) or any(re.search(rf"\b{re.escape(n)}\b", piece) for n in names)):
                return [(line, piece)]
    return []


def classify_host_in(text: str) -> str:
    """The riskiest kind of destination named on a line: exfil (capture and tunnel services), raw-ip, plain-http..."""
    from ..indicators import EXFIL_HOSTS
    if EXFIL_HOSTS.search(text):
        return "exfil"
    kinds = [classify_host(u) for u in re.findall(r"\b(?:https?|ftp)://[^\s\"'<>`)\]}|]+", text, re.I)]
    for kind in ("raw-ip", "lookalike", "plain-http"):
        if kind in kinds:
            return kind
    return kinds[0] if kinds else ""
