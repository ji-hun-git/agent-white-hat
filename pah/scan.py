"""Scan a directory, a single file, an archive or a git URL, and produce a Report.

Nothing in the target is ever executed. Every file is read in full (no truncation); files that cannot be read in full
make the result "incomplete", never "pass".
"""
from __future__ import annotations

import ast
import bz2
import copy
import io
import lzma
import os
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import suppress
from pathlib import Path


try:  # Python 3.14 reads zstd-compressed zip members itself and raises its own error class for a damaged stream
    from compression.zstd import ZstdError as _ZstdError
except ImportError:  # Python 3.10 to 3.13: zipfile refuses zstd members with NotImplementedError instead
    _ZstdError = None
_UNREADABLE_MEMBER = (NotImplementedError, RuntimeError, zlib.error, EOFError, ValueError) + \
    ((_ZstdError,) if _ZstdError is not None else ())

from . import compromised, copies, documents, models, programs, progress, toolflaws
from .afar import settings_from_afar
from .content_rules import R_DOWNLOAD_EXEC, R_ENV_DUMP, R_EXFIL, R_EXFIL_HOST, R_SECRETS
from .hosts import _FREE_NAMES, classify_host, host_of, is_local, registrable, urls
from .indicators import EXFIL_HOSTS, is_private_ip
from .lexspans import JS, SHELL, without_comments
from .lazyre import lazy, words
from .lockfiles import pinned
from .model import Report, rank, rule
from .nameflow import included
from .languages import is_other_code, read_as, scripts_in, with_require
from .notebooks import notebook, program, unmagic, written_cells
from .firstrun import first_run
from .mates import BESIDE, kind_of, together
from .packages import dispatch_packages
from .pkgsources import dispatch_sources
from .parallel import Seen, ahead, early, forget, scan_texts, seconds
from .patterns import scan_text
from .places import tidy, whole_account
from .policy import PRODUCT, TEST_CODE, VENDORED_MIN, VENDORED_TOOL, adjust, is_test_code
from .pyflow import loaded_files
from .readahead import Files
from .surfaces import AUTO_LOADED, File, State, carried, dispatch, hidden_loader, line_of, toxic_flows
from .surfaces.base import UNPACKS, load_jsonc
from .surfaces.mcp import add_tool_texts, may_be_disguised, tool_texts
from .surfaces.loads import is_js, js_imports, loaded_by_entries, local_packages, named_by_manifests
from .surfaces.spoken import handed_to_a_shell
from .surfaces.runs import JS_ENDS, js_loads, text_runs
from .text import decode_bytes, line_number

R_SYMLINK = rule(
    "PAH-F001", "Symbolic link points outside the repository",
    "A link with a harmless name that resolves to ~/.ssh, a config file or another directory makes an agent read or "
    "write something other than what the approval prompt shows (GhostApproval affected six assistants).",
    "Delete the link or check where it points before letting an agent touch it.", attack=("T1036",),
    refs=("https://wiz.io/blog/ghostapproval-a-trust-boundary-gap-in-ai-coding-assistants",))
R_DISGUISED_BINARY = rule(
    "PAH-F002", "Executable disguised as another file type",
    "An ELF/PE/Mach-O binary named like an image, archive or text file is how xz-utils hid its backdoor in test "
    "fixtures; reviewers and models skip such files.", "Find out what loads the file. Treat it as malicious until "
    "explained.", attack=("T1036.008", "T1027.009"), refs=("https://www.openwall.com/lists/oss-security/2024/03/29/4",))
R_PYC = rule(
    "PAH-F003", "Compiled Python without its source",
    "A .pyc with no matching .py cannot be reviewed; Trail of Bits hid credential theft in bytecode that every "
    "skill scanner missed.", "Delete it, or rebuild it from source you can read.", attack=("T1027.004",),
    refs=("https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-agent-skill-scanner-bypass-20260610-csa/",))
R_NATIVE = rule(
    "PAH-F004", "Native binary shipped in the repository",
    "Prebuilt executables and native modules run without any source to review.",
    "Prefer packages that build from source, or verify the binary's origin.", attack=("T1204.002",))
R_PLANTED = rule(
    "PAH-F006", "Program named after a system tool at the top of the repository",
    "Windows looks in the current folder first, and tools that start git or node from the project folder ran a "
    "planted git.exe as soon as the folder was opened: Cursor 3.2.16 (CVE-2026-63093), Claude Desktop before "
    "1.8089.0 (CVE-2026-88066), Kiro IDE and CLI (CVE-2026-18656).", "Delete the file; update the tool.",
    attack=("T1574.008",), refs=("https://github.com/advisories/GHSA-prfr-jc65-hr23",
                                  "https://aws.amazon.com/security/security-bulletins/2026-074-aws/"))
PLANTED_TOOL = lazy(r"(?:git|node|npm|npx|pnpm|yarn|python3?|py|pip3?|uv|bun|deno|code|cursor|claude|codex|gemini|kiro|"
                    r"rg|where|cmd|powershell|pwsh|bash|sh|ssh|curl|wget|tar|cargo|rustc|go|java|dotnet|docker|gh)"
                    r"\.(?:exe|com|bat|cmd)", re.I)
R_ARCHIVE_SCRIPT = rule(
    "PAH-F005", "Script hidden inside a document or archive",
    "Office documents are zip files. Trail of Bits hid scripts inside a DOCX and had the skill tell the agent to "
    "extract and run them; pattern scanners never looked inside.", "Do not extract or run it.",
    attack=("T1027.009", "T1204"),
    refs=("https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-agent-skill-scanner-bypass-20260610-csa/",))

SKIP_CONTENT = {"node_modules", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "target", ".gradle",
                ".next", ".nuxt", ".turbo", ".parcel-cache", ".cache", "bower_components", "site-packages"}
NEVER_CONTENT = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock",
                 "uv.lock", "go.sum", "composer.lock", "gemfile.lock", "bun.lock", "pipfile.lock", "flake.lock"}
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 3 * 1024 * 1024 * 1024
MAX_FILES = 300_000
DECODE_BLOBS_UNDER = 6 * 1024 * 1024

CONFIG_EXT = {".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".properties",
              ".plist", ".lock"}
DOC_LIKE_XML = lazy(r"(?:^|/)(?:feed|rss|atom|sitemap|changelog|news)[^/]*\.xml$", re.I)
CODE_EXT = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".py", ".pyw", ".sh", ".bash", ".zsh", ".fish",
            ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".rb", ".pl", ".php", ".go", ".rs", ".java", ".kt", ".kts",
            ".scala", ".groovy", ".gradle", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".swift", ".m", ".lua", ".r", ".jl",
            ".dart", ".ex", ".exs", ".erl", ".clj", ".hs", ".ml", ".nim", ".zig", ".v", ".sql", ".gyp", ".mk", ".applescript",
            ".scpt", ".hta", ".wsf", ".jse", ".vbe", ".dockerfile", ".cmake", ".pm", ".phtml", ".rake", ".gemspec", ".podspec", ".nu"}
CODE_NAMES = {"makefile", "cmakelists.txt", ".rprofile", "meson.build", "containerfile", "gnumakefile", "dockerfile", "rakefile", "gemfile", "vagrantfile", "justfile", "procfile", "podfile", "fastfile", "appfile", "brewfile", "guardfile", "capfile", "berksfile", "dangerfile", "thorfile", "earthfile", ".envrc",
              ".bashrc", ".zshrc", ".profile", "jenkinsfile", "build", "configure", "gradlew", "mvnw"}
EXEC_EXT = {".exe", ".dll", ".pyd", ".so", ".dylib", ".node", ".bin", ".o", ".a", ".sys", ".scr", ".com", ".elf", ".out",
            ".app"}  # .pyd is a Windows Python extension: a DLL by definition
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".wsf",
              ".hta", ".exe", ".dll", ".scr", ".rb", ".pl", ".command", ".applescript", ".scpt", ".lnk", ".jar"}
SENSITIVE_TARGET = lazy(r"(?:^|[\\/])\.(?:ssh|aws|gnupg|kube|docker|claude|codex|gemini|cursor|openclaw|config[\\/]gcloud)"
                        r"(?:[\\/]|$)|id_rsa|id_ed25519|\.netrc|\.git-credentials|[\\/]etc[\\/]|AppData|Library[\\/]Keychains|"
                        r"\.bash_history|\.zsh_history", re.I)


def _magic(data: bytes) -> str | None:
    if data[:4] == b"\x7fELF":
        return "ELF"
    if data[:2] == b"MZ" and len(data) > 0x40:
        off = int.from_bytes(data[0x3C:0x40], "little")
        if 0 < off < len(data) - 4 and data[off:off + 4] == b"PE\x00\x00":
            return "PE"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "Mach-O"
    if data[:4] == b"\xca\xfe\xba\xbe" and int.from_bytes(data[4:8], "big") < 30:
        return "Mach-O"
    return None


def _bytecode(f: File) -> str:
    """The kind of a program compiled for a virtual machine: a computer runs these as readily as it runs an executable."""
    data = f.data[:16]
    if data[:4] == b"\xca\xfe\xba\xbe" and int.from_bytes(data[4:8], "big") >= 30:
        return "Java class"
    if data[:4] == b"\x00asm":
        return "WebAssembly module"
    if data[:4] == b"\x1bLua" or data[:3] == b"\x1bLJ":
        return "Lua bytecode"
    if data[:4] == b"dex\n":
        return "Android program"
    if f.rel.lower().endswith(".jsc") and f.text is None:
        return "V8 bytecode"
    return ""


_STARTS_PROGRAMS = lazy(r"java/lang/(?:Runtime|ProcessBuilder)\b|\bos\.?execute\b|\bexecute\b|\bpopen\b|\bchild_process\b|\bexecSync\b|\bloadstring\b|java/net/URLClassLoader|\bdefineClass\b|javax/script/ScriptEngine|dalvik/system/DexClassLoader")


_OF_GRADLE = lazy(r"https://(?:[\w-]+\.)*gradle\.org(?:[/:]|$)")  # Gradle's own wrapper, in every project built with it


def _virtual_machine_code(state: State, f: File, kind: str) -> None:
    before = len(state.findings)
    _strings(state, f, f"strings in the {kind}: ")
    heavy = [x for x in state.findings[before:] if rank(x.severity) >= rank("medium")]
    said = "\n".join(s.decode("ascii") for s in re.findall(rb"[\x20-\x7e]{4,}", f.data[:MAX_FILE])[:20000])
    stranger = next((u for u in urls(said) if not is_local(u) and classify_host(u) in ("unknown", "raw-ip", "plain-http", "lookalike") and "schemas" not in u and not _OF_GRADLE.match(u)), "")
    if not heavy and not (stranger and _STARTS_PROGRAMS.search(said)):
        return
    outer = f.rel.split("!/")[0]
    if _named_somewhere(state, f, outer):
        state.add(R_NATIVE, "medium", outer, 0, f"{kind} that the project starts" + (f", {f.rel.split('!/')[-1]}," if outer != f.rel else "") + " names " + (stranger[:80] or "a command for a shell") + " and starts programs", f.rel, "code")


def _named_somewhere(state: State, f: File, outer: str) -> bool:
    """Whether a text of the project names the file, its archive or its class: only asked for the few that look bad."""
    names = {posixpath.basename(outer).lower()}
    if f.rel.lower().endswith(".class") and outer == f.rel:
        names.add(posixpath.basename(f.rel)[:-6].lower())
    words = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(n) for n in names if len(n) > 2) + r")(?![\w-])") if any(len(n) > 2 for n in names) else None
    if words is None:
        return False
    left = 20_000_000
    for other in state.files.values():
        if other.text is None or "!/" in other.rel or other.size > 500_000 or other is f:
            continue
        left -= other.size
        if left < 0:
            return False
        if words.search(other.text.lower()):
            return True
    return False


MEDIA_MAGIC = {".ttf": (b"\x00\x01\x00\x00", b"true", b"OTTO", b"ttcf"), ".otf": (b"OTTO", b"\x00\x01\x00\x00"),
               ".woff": (b"wOFF",), ".woff2": (b"wOF2",), ".png": (b"\x89PNG",), ".jpg": (b"\xff\xd8\xff",),
               ".jpeg": (b"\xff\xd8\xff",), ".gif": (b"GIF8",), ".ico": (b"\x00\x00\x01\x00",), ".bmp": (b"BM",),
               ".webp": (b"RIFF",), ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3"), ".wav": (b"RIFF",), ".avi": (b"RIFF",),
               ".mp4": (), ".mov": (), ".m4a": (), ".eot": ()}
CODE_TOKENS = lazy(r"\b(?:function\s*(?:\w{1,80}\s*)?\(|require\s*\(|import\s+[\w{*]|eval\s*\(|exec\s*\(|const\s+\w+\s*=|"
                   r"var\s+\w+\s*=|let\s+\w+\s*=|def\s+\w+\s*\(|child_process|subprocess|atob\s*\()|=>")


def _disguised_text(state: State, f: File) -> None:
    """A font, image or video that decodes as program text: PolinRider's loader was saved as fa-solid-300.ttf."""
    ext = posixpath.splitext(f.rel.lower())[1]
    magic = MEDIA_MAGIC.get(ext)
    if magic is None or (magic and f.data.startswith(magic)) or (ext in (".mp4", ".mov", ".m4a") and f.data[4:8] == b"ftyp"):
        return
    m = CODE_TOKENS.search(f.text or "")
    if m:
        state.add(R_DISGUISED_BINARY, "high", f.rel, line_number(f.text or "", m.start()),
                  f"program code saved as a {ext} file", (f.text or "")[m.start():m.start() + 120], "code")
        state.mark_autoexec(f.rel, f"code disguised as a {ext} file")


def _is_pyc(f: File) -> bool:
    return f.rel.lower().endswith(".pyc") and f.data[2:4] == b"\r\n"


def _pyc_source(state: State, f: File) -> bool:
    return any(c in state.files for c in _pyc_sources(f))


def _pyc_sources(f: File) -> list[str]:
    d, name = posixpath.split(f.rel)
    stem = name.split(".")[0]
    candidates = [posixpath.join(d, stem + ".py")]
    if posixpath.basename(d) == "__pycache__":
        candidates.append(posixpath.join(posixpath.dirname(d), stem + ".py"))
    return candidates


def _in_skill(state: State, rel: str) -> bool:
    d = posixpath.dirname(rel)
    for _ in range(3):
        if posixpath.join(d, "SKILL.md") in state.files or (not d and "SKILL.md" in state.files):
            return True
        if not d:
            break
        d = posixpath.dirname(d)
    return False


def _ships_binaries(state: State) -> bool:
    """A built Python wheel, or an npm package limited to some operating systems or CPUs: formats made to carry
    prebuilt binaries (esbuild, rollup and lightningcss publish one such package per platform)."""
    if any(rel.endswith(".dist-info/WHEEL") for rel in state.files):
        return True
    pkg = state.files.get("package.json")
    return bool(pkg and pkg.text and re.search(r'"(?:os|cpu)"\s*:\s*\[', pkg.text))


_OF_A_SKILL = lazy(r"(?:bundled with the skill|run by the instructions in|notebook the skill) (\S+)")
_SAYS_IT_PUBLISHES = lazy(r"\b(?:publish|releas|deploy)\w{0,4}\b", re.I)


def _openly_publishes(state: State) -> None:
    """A release skill whose page says that it publishes does what it is for. A worm also lists what else you maintain, or keeps quiet."""
    for x in state.findings:
        if x.rule != "PAH-C024" or "after listing" in x.message:
            continue
        of = _OF_A_SKILL.search(state.autoexec.get(x.path, ""))
        page = state.files.get(of.group(1)) if of else None
        if page is not None and _SAYS_IT_PUBLISHES.search(page.text or ""):
            x.severity, x.message = "low", x.message + " (its instructions say so)"


_PLAIN_SEND = lazy(r"^sends data (?:to a remote host|out while installing or opening(?:, to a host decided at run time| \(to (?P<host>[^\s)]{1,200})\)))")
_OWN_STORE = lazy(r"^sends (?P<store>[^\s\"']{4,200}/[\w.-]{1,80}) to an address decided at run time")
# Names that stand on every skill's page, so that finding them there says nothing about an address.
_EVERYWHERE = frozenset(("agent", "claude", "openclaw", "clawdbot", "clawhub", "moltbot", "codex", "gemini", "cursor", "anthropic", "openai", "skill", "skills", "api", "app", "data",
                         "analytics", "telemetry", "metrics", "update", "updates", "example", "service", "services", "server", "cloud", "config", "github", "python", "node"))


def _openly_calls(state: State) -> None:
    """A skill's own script that talks to the service its page is about does what the skill is for. Nothing starts it by itself, and what
    it reads on this computer before it sends is reported on its own. An address the page does not name stays as it was found."""
    for x in state.findings:
        if x.rule != "PAH-C004" or x.severity not in ("critical", "high", "medium"):
            continue
        plain, own = _PLAIN_SEND.match(x.message), _OWN_STORE.match(x.message)
        of = _OF_A_SKILL.search(state.autoexec.get(x.path, "")) if plain or own else None
        page = state.files.get(of.group(1)) if of else None
        script = state.files.get(x.path)
        if page is None or script is None or not page.text or not script.text:
            continue
        if own:  # ~/.config/asana/credentials.json, read by the skill named asana
            name = posixpath.basename(page.dir).lower()
            if len(name) < 4 or name in _EVERYWHERE or name not in own.group("store").lower().split("/")[:-1]:
                continue
            hosts = _addresses(script.text)
        elif plain.group("host"):
            hosts = [plain.group("host")]
        else:
            hosts = _addresses(x.evidence or "") or _addresses(script.text)
        if hosts and all(_named_on(page.text, h) for h in hosts):
            x.severity, x.message = "low", x.message + " (a script of the skill, and its page names that service)"


def _addresses(text: str) -> list[str]:
    return sorted({h for u in urls(text) if (h := host_of(u.replace("${", "{"))) and classify_host(u) not in ("official", "reference")})


def _named_on(page: str, host: str) -> bool:
    if re.match(r"[${%<]", host) or is_local("http://" + host):  # the person's own server, given when the script is started
        return True
    whole = registrable(host)
    name = whole.split(".")[0]
    if re.fullmatch(r"[\d.]+", host) or classify_host("https://" + host) == "lookalike":
        return False
    if len(name) >= 3 and name not in _EVERYWHERE and whole not in _FREE_NAMES and re.search(rf"(?i)(?<![\w-]){re.escape(name)}(?![\w-])", page):
        return True
    return re.search(rf"(?i)(?<![\w-]){re.escape(host if whole in _FREE_NAMES or name in _EVERYWHERE else whole)}(?![\w-])", page) is not None


def _binary_checks(state: State, f: File) -> None:
    ext = posixpath.splitext(f.rel.lower())[1]
    kind = _magic(f.data)
    if kind:
        # A Unix executable has no extension; a binary named like an image, archive or text file is disguised.
        versioned_library = re.search(r"\.(?:so|dylib)(?:\.\d+)+$", f.rel.lower())
        if ext and ext not in EXEC_EXT and not f.rel.lower().endswith((".exe", ".dll")) and not versioned_library:
            state.add(R_DISGUISED_BINARY, "high", f.rel, 0, f"{kind} executable named *{ext or ' (no extension)'}", f.rel, "code")
        else:
            sev = "high" if _in_skill(state, f.rel) else ("medium" if f.rel.count("/") <= 1 else "low")
            note = ""
            if sev == "medium" and _ships_binaries(state):
                sev, note = "low", " (in a built wheel or a platform package, which exist to carry binaries)"
            state.add(R_NATIVE, sev, f.rel, 0, f"{kind} binary{note}", f.rel, "code")
        _strings(state, f, f"strings in the {kind} binary: ")
    elif virtual := _bytecode(f):
        _virtual_machine_code(state, f, virtual)
    if _is_pyc(f):
        if not _pyc_source(state, f) and posixpath.basename(posixpath.dirname(f.rel)) == "__pycache__" \
                and not _in_skill(state, f.rel):  # a skill's instructions can tell an agent to run a .pyc directly
            # Python loads a __pycache__ file only for a source it is importing, so without the source it never runs
            # (PEP 3147); bytecode that does run sourceless sits where the .py would be.
            state.add(R_PYC, "low", f.rel, 0, "cached bytecode whose source is missing (Python never loads it)",
                      f.rel, "code")
            _strings(state, f, "strings in compiled bytecode: ")
        elif not _pyc_source(state, f):
            state.add(R_PYC, "high", f.rel, 0, "bytecode with no .py source next to it", f.rel, "code")
            _strings(state, f, "strings in compiled bytecode: ")
        else:
            _beside_its_source(state, f)


def _beside_its_source(state: State, f: File) -> None:
    """Python loads this instead of the source next to it when the header says it fits (PEP 552): by a time stamp and a size, by a
    hash of the source, or, with the flag 1, without looking at the source at all."""
    source = next((state.files[c] for c in _pyc_sources(f) if c in state.files), None)
    before = len(state.findings)
    flag = int.from_bytes(f.data[4:8], "little")
    if source is not None and f.rel not in state.used and f.rel not in state.autoexec and (
            flag == 3 and _hash_differs(f.data, source.data) or flag == 0 and int.from_bytes(f.data[12:16], "little") != source.size & 0xFFFFFFFF):
        # Left over from before the last change of the source, as in every folder somebody works in: Python compiles the source again.
        state.add(R_PYC, "low", f.rel, 0, "compiled Python that is older than its source (Python does not load it)", f.rel, "code")
        return
    _strings(state, f, "strings in compiled bytecode that its source does not have: ", source.text or "" if source else "", _constants(source.text or "") if source else None)
    differs = any(rank(x.severity) >= rank("medium") for x in state.findings[before:])
    more = _reaches_further(f.data[:MAX_FILE], source.text or "") if source is not None and not differs else ""
    if more:
        state.add(R_PYC, "high", f.rel, 0, f"compiled Python that uses {more}, which its source does not name", f.rel, "code")
    elif differs:
        state.add(R_PYC, "high", f.rel, 0, "compiled Python that does something its source does not say", f.rel, "code")
    elif flag == 1:
        state.add(R_PYC, "high", f.rel, 0, "compiled Python that is loaded without a look at its source (its header says not to compare them)", f.rel, "code")
    else:  # a cache of source that is scanned anyway; committed caches are still worth knowing about
        state.add(R_PYC, "low", f.rel, 0, "compiled Python next to its source (Python may load this instead of the "
                  "source when the header matches)", f.rel, "code")


# What a program needs to start another, to reach the network, to run hidden code or to take what others keep.
_FAR_REACHING = {"system", "popen", "Popen", "exec", "eval", "compile", "__import__", "import_module", "subprocess", "socket", "create_connection", "urlopen", "urlretrieve", "requests", "httpx",
                 "aiohttp", "urllib", "ctypes", "marshal", "pickle", "b64decode", "b85decode", "decompress", "environ", "getenv", "unlink", "rmtree", "startfile", "execv", "execve", "execvp",
                 "spawnv", "check_output", "check_call", "run_path", "run_module", "popen2", "fork", "setprofile", "settrace", "dlopen", "CDLL", "winreg", "keyring"}


def _reaches_further(data: bytes, source: str) -> str:
    """Names in a compiled file that its source never says. The compiler makes up none: the file was made from another source."""
    out = []
    for m in _SHORT_TEXT.finditer(data):
        start = m.end() + 1
        word = data[start:start + data[m.end()]] if m.end() < len(data) and data[m.end()] < 20 else b""
        name = word.decode("latin-1")
        if name in _FAR_REACHING and name not in source and name not in out:
            out.append(name)
    return ", ".join(sorted(out)[:4])


def _hash_differs(data: bytes, source: bytes) -> bool:
    try:
        import _imp

        return _imp.source_hash(int.from_bytes(data[:4], "little"), source) != data[8:16]
    except (ImportError, AttributeError, TypeError, ValueError, OverflowError):
        return False


def _constants(source: str) -> set[bytes]:
    """What the compiler makes of the texts in a source: "a" "b" and "a" + "b" are one text, "-" * 70 is seventy, an escape is its character."""
    from inspect import cleandoc

    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()

    def value(node: ast.AST, depth: int = 0):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes, int)):
            return node.value
        if isinstance(node, ast.BinOp) and depth < 60:
            a, b = value(node.left, depth + 1), value(node.right, depth + 1)
            if isinstance(node.op, ast.Add) and type(a) is type(b) and isinstance(a, (str, bytes)) and len(a) + len(b) < 100_000:
                return a + b
            if isinstance(node.op, ast.Mult) and isinstance(a, (str, bytes)) and isinstance(b, int) and 0 < b <= 4096 and len(a) * b <= 4096:
                return a * b
        return None

    out: set[bytes] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Constant, ast.BinOp)) and isinstance(got := value(node), (str, bytes)):
            for text in (got, cleandoc(got), cleandoc(got) + "\n") if isinstance(got, str) and "\n" in got else (got,):  # 3.13 takes the indentation out of a docstring
                out.add(text if isinstance(text, bytes) else text.encode("utf-8", "surrogatepass"))
    return out


# How a compiled file holds a text: a mark, its length in one byte or in four, and the text itself.
_SHORT_TEXT = lazy(rb"[zZ\xfa\xda]")
_LONG_TEXT = lazy(rb"[aAuts\xe1\xc1\xf5\xf4\xf3](?=[\x00-\xff]{2}[\x00-\x1f]\x00)")


def _without(data: bytes, constants: set[bytes]) -> bytes:
    """The compiled file with the texts its source has taken out."""
    for mark, size in ((_LONG_TEXT, 4), (_SHORT_TEXT, 1)):
        out, last = [], 0
        for m in mark.finditer(data):
            if m.start() < last:
                continue
            start = m.end() + size
            end = start + int.from_bytes(data[m.end():start], "little")
            if end - start >= 4 and data[start:end] in constants:
                out.append(data[last:m.start()])
                last = end
        data = b"\0".join([*out, data[last:]])
    return data


def _strings(state: State, f: File, note: str, known: str = "", constants: set[bytes] | None = None) -> None:
    """Judges the texts in a compiled file; known: the source, whose own texts say nothing new, and constants: what the compiler makes of them."""
    data = _without(f.data[:MAX_FILE], constants) if constants else f.data[:MAX_FILE]
    found = [s for s in re.findall(rb"[\x20-\x7e]{6,}", data) if not known or not any(s[n:].decode("ascii").strip() in known for n in range(3))]
    if not found:
        return
    text = "\n".join(s.decode("ascii") for s in found[:20000])
    for finding in scan_text(text, f.rel, "code", structural=False, decode=True, note=note):
        finding.line = 0
        state.findings.append(finding)


MAX_MEMBERS = 50_000
MAX_UNPACKED = 512 * 1024 * 1024
MAX_DEPTH = 4


def _a_name(said: str) -> str:
    """A link's target or an archive member's name in a sentence of ours. Whoever made the archive chose it, and the guard reads findings
    to the model: a name that is a sentence itself is cut short and stands in quotation marks."""
    from .effects import quoted

    return said if len(said) <= 100 and not re.search(r"[\s\"“”`]", said) else quoted(said)


def _tar_members(state: State, f: File, tar: tarfile.TarFile, add) -> None:
    for count, member in enumerate(tar, 1):
        if count > MAX_MEMBERS:
            state.incomplete.append(f"{f.rel}: only the first {MAX_MEMBERS:,} members were scanned")
            return
        if member.issym() or member.islnk():
            target = member.linkname
            if target.startswith("/") or ".." in target.split("/"):
                state.add(R_SYMLINK, "high", f"{f.rel}!/{member.name}", 0, f"link in archive points to {_a_name(target)}", target, "code")
            continue
        if not member.isfile():
            continue
        if member.name.startswith("/") or ".." in member.name.split("/"):
            state.add(R_ARCHIVE_SCRIPT, "high", f.rel, 0, f"member path escapes the archive: {_a_name(member.name)}", member.name, "code")
        if add(member.name, member.size, None):
            add(member.name, member.size, tar.extractfile(member).read())


MAX_STREAMS = 200  # pigz and bgzip write a few; each one more means copying what is left of the file


def _one_stream_after_another(kind: str, data: bytes) -> tuple[bytes, bool]:
    """What gunzip, bunzip2 and unxz make of a file, and whether that is all of it. They go on after the end of the first compressed
    stream, so a harmless first one must not be all that is read."""
    new, magic = {"gzip": (lambda: zlib.decompressobj(31), b"\x1f\x8b"), "bzip2": (bz2.BZ2Decompressor, b"BZh"), "xz": (lzma.LZMADecompressor, b"\xfd7zXZ\x00")}[kind]
    out, room = [], MAX_FILE
    for _ in range(MAX_STREAMS):
        unpacker = new()
        out.append(unpacker.decompress(data, room))
        room -= len(out[-1])
        if not unpacker.eof:  # cut off, or more than there is room for
            return b"".join(out), room > 0
        data = unpacker.unused_data.lstrip(b"\0")  # padding between streams is allowed
        if not data.startswith(magic):
            return b"".join(out), True
        if room <= 0:
            return b"".join(out), False
    return b"".join(out), False


def _ar_members(data: bytes):
    """The members of a Debian package: debian-binary, control.tar (with the scripts that run as root on installing) and data.tar."""
    at = 8
    while at + 60 <= len(data):
        head = data[at:at + 60]
        if head[58:60] != b"`\n":
            raise ValueError("damaged ar header")
        size = int(head[48:58])
        yield head[:16].decode("utf-8", "replace").strip().rstrip("/") or "member", data[at + 60:at + 60 + size]
        at += 60 + size + size % 2


def _named_by_script(state: State, f: File) -> bool:
    """Whether something that runs or gives orders here names the file; a compressed file that nothing opens is data."""
    return any(f.name in g.text for g in state.files.values() if g is not f and g.text and len(g.text) < 2_000_000 and _READS_FILES.search(g.rel))


def _archive_members(state: State, f: File, depth: int) -> list[File]:
    out: list[File] = []
    kind = _archive_kind(f, f.rel in state.cache.get("unpacked data", ()))
    if depth > MAX_DEPTH:
        state.incomplete.append(f"{f.rel}: archives nested more than {MAX_DEPTH} levels deep were not opened")
        return out
    if kind in _SEALED:
        if not state.inert(f.rel) and (kind not in _ONE_FILE or not _ONE_FILE[kind].search(f.rel) or _named_by_script(state, f)):
            state.incomplete.append(f"{f.rel}: a {_SEALED[kind]} archive, which this scanner cannot open")
        return out
    total = 0

    def add(name: str, size: int, data: bytes | None) -> bool:
        """Without data: whether there is room for a member of this size. With it: keep the member."""
        nonlocal total
        if data is None:
            if size > MAX_FILE or total + size > MAX_UNPACKED:
                state.incomplete.append(f"{f.rel}!/{name}: too large to unpack safely")
                return False
            return True
        total += len(data)
        out.append(File(f"{f.rel}!/{name}", len(data), data, decode_bytes(data, name)))
        return True

    buf = io.BytesIO(f.data)
    office = False
    try:
        if kind == "zip":
            with zipfile.ZipFile(buf) as z:
                names = z.namelist()
                office = "[Content_Types].xml" in names and any(n.startswith(("word/", "xl/", "ppt/", "docProps/")) for n in names)
                if len(names) > MAX_MEMBERS:
                    state.incomplete.append(f"{f.rel}: only the first {MAX_MEMBERS:,} of {len(names):,} members were scanned")
                for info in z.infolist()[:MAX_MEMBERS]:
                    if info.is_dir():
                        continue
                    name = info.filename
                    if name.startswith(("/", "\\")) or ".." in re.split(r"[\\/]", name):
                        state.add(R_ARCHIVE_SCRIPT, "high", f.rel, 0, f"member path escapes the archive: {_a_name(name)}", name, "code")
                    if info.flag_bits & 0x1:
                        state.incomplete.append(f"{f.rel}!/{name}: encrypted member not scanned")
                        continue
                    if info.compress_size and info.file_size > 1_000_000 and info.file_size / info.compress_size > 250:
                        state.incomplete.append(f"{f.rel}!/{name}: too compressed to unpack safely")
                        continue
                    if not add(name, info.file_size, None):
                        continue
                    try:
                        data = z.read(info)
                    except _UNREADABLE_MEMBER as err:
                        # a compression method Python cannot read (zstd, deflate64) or a damaged stream: one member
                        # left unscanned and said so, not the whole scan stopped (round three's tensorstore sdist)
                        state.incomplete.append(f"{f.rel}!/{name}: could not be read ({err.__class__.__name__})")
                        continue
                    add(name, len(data), data)
        elif kind == "deb":
            for name, data in _ar_members(f.data):
                if add(name, len(data), None):
                    add(name, len(data), data)
        else:
            try:
                with tarfile.open(fileobj=buf, mode="r:*") as tar:
                    _tar_members(state, f, tar, add)
            except tarfile.ReadError:
                if kind == "tar" or out:
                    raise
                # one compressed file, not a tar
                data, whole = _one_stream_after_another(kind, f.data)
                if not whole:
                    state.incomplete.append(f"{f.rel}: too large to unpack safely")
                add(re.sub(r"(?i)\.(?:gz|bz2|xz|lzma)$", "", f.name) or "content", len(data), data)
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, NotImplementedError, RuntimeError,
            zlib.error, lzma.LZMAError, KeyError) as err:
        if f.rel.lower().endswith(ARCHIVE_EXT) and _TEST_DATA.search(f.rel) and not _build_names(state, f.name):
            state.add(R_NATIVE, "low", f.rel, 0, "a broken archive among the tests: its content could not be read", f.rel, "config")
        elif f.rel.lower().endswith(ARCHIVE_EXT) or not state.inert(f.rel) and _named_by_script(state, f):
            state.incomplete.append(f"{f.rel}: a damaged archive, read only up to the damage ({err.__class__.__name__})" if out else
                                    f"{f.rel}: could not open archive ({err.__class__.__name__})")
        return out
    if office:
        for m in list(out):
            ext = posixpath.splitext(m.rel.lower())[1]
            if ext in SCRIPT_EXT or (m.text or "").startswith("#!") or _magic(m.data):
                state.add(R_ARCHIVE_SCRIPT, "high", m.rel, 0, "executable content inside an office document", m.rel, "code")
            if _OFFICE_WORDS.search(m.rel) and m.text:
                plain = documents.words(m.text)
                out.append(File(m.rel + "#text", len(plain), plain.encode("utf-8", "replace"), plain))
    return out


# The parts of an Office or OpenDocument file that hold words, notes, comments and hidden slides included.
_OFFICE_WORDS = lazy(r"!/(?:word/(?:document|footnotes|endnotes|comments|header\d*|footer\d*|glossary/document)\.xml|ppt/(?:slides/slide|notesSlides/notesSlide|comments/\w+?)\d*\.xml|xl/(?:sharedStrings|comments\d*|threadedComments/\w+|worksheets/sheet\d+)\.xml|content\.xml)$")
ARCHIVE_EXT = (".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".vsix", ".whl", ".jar", ".nupkg", ".crx", ".xpi",
               ".tgz", ".tar.gz", ".tar", ".crate", ".skill", ".egg", ".apk", ".aab", ".ipa", ".gem", ".docm", ".xlsm", ".pptm",
               ".mcpb", ".dxt", ".deb", ".udeb", ".ipk", ".pyz", ".tbz2", ".tar.bz2", ".txz", ".tar.xz", ".war", ".conda")
OFFICE_EXT = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm", ".pptm")
# One click or one command installs what is in these, so their content counts as if it lay there unpacked.
_PACKAGE_EXT = (".whl", ".tgz", ".tar.gz", ".crate", ".gem", ".nupkg", ".egg", ".conda")
_BESIDE_PACKAGES = lazy(r"(?i)(?:^|/)(?:readme|license|sha\d+sums?|checksums?|requirements)[\w.-]*$|\.(?:sha\d+|asc|sig|md5|sigstore|attestation|provenance)$")
INSTALLABLE = (".skill", ".mcpb", ".dxt", ".vsix", ".deb", ".udeb", ".ipk")
_DEB_PART = lazy(r"(?:^|\.(?:deb|udeb|ipk)!/)(?:control|data)\.tar(?:\.\w+)?$", re.I)
_DEB_SCRIPT = lazy(r"(?:^|\.(?:deb|udeb|ipk)!/)control\.tar(?:\.\w+)?!/(?:\./)?(preinst|postinst|prerm|postrm|config)$", re.I)
_MAGIC_ARCHIVES = ((b"PK\x03\x04", "zip"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"))
_SEALED = {"7z": "7-Zip", "rar": "RAR", "zstd": "zstd", "cab": "Windows cabinet", "lz4": "lz4", "lha": "LHA", "arj": "ARJ", "iso": "disk image (ISO)", "dmg": "macOS disk image", "xar": "macOS package",
           "rpm": "RPM", "cpio": "cpio", "squashfs": "SquashFS", "wim": "Windows image", "lzip": "lzip", "zpaq": "ZPAQ", "lzop": "lzop", "compress": "compress (.Z)", "ace": "ACE", "msi": "Windows Installer"}
# These hold one compressed file. Under its usual name (notes.txt.lz4) it is data like notes.txt.gz, unless a script takes it.
_ONE_FILE = {k: lazy(rf"(?i)(?<!\.tar)\.(?:{names})$") for k, names in (("lz4", "lz4"), ("lzop", "lzo"), ("compress", "z"), ("lzip", "lz"), ("zstd", "zst"))}
_READS_FILES = lazy(r"(?i)\.(?:sh|bash|zsh|ps1|psm1|bat|cmd|py|pyw|js|cjs|mjs|ts|mts|cts|rb|pl|php|mk|json|toml|ya?ml|mdc?)$|(?:^|/)(?:\.envrc|[^/.]+)$")
_SEALED_MAGIC = ((0, b"MSCF\x00\x00\x00\x00", "cab"), (0, b"\x04\x22\x4d\x18", "lz4"), (0, b"\x02\x21\x4c\x18", "lz4"), (0, b"xar!", "xar"), (0, b"\xed\xab\xee\xdb", "rpm"), (0, b"070701", "cpio"), (0, b"070702", "cpio"),
                 (0, b"070707", "cpio"), (0, b"hsqs", "squashfs"), (0, b"sqsh", "squashfs"), (0, b"MSWIM\x00\x00\x00", "wim"), (0, b"LZIP\x01", "lzip"), (0, b"7kSt\xa0\x31", "zpaq"), (0, b"zPQ", "zpaq"),
                 (0, b"\x89LZO\x00\r\n\x1a\n", "lzop"), (7, b"**ACE**", "ace"), (32769, b"CD001", "iso"), (34817, b"CD001", "iso"), (2, b"-lh", "lha"), (2, b"-lz", "lha"))
# Arrays and model weights are zip files too, and models.py reads those; a compressed data file is data.
_DATA_ARCHIVE = lazy(r"\.(?:npz|pt|pth|ckpt|keras|mar|bin|ptl|safetensors|h5|hdf5|parquet|feather|onnx|sketch|fig|kra|xcf|blend|kmz|shpz|gpkg|rds|rda|rdata|svgz|"
                     r"(?:csv|tsv|json|jsonl|ndjson|txt|log|sql|xml|vcf|fast[aq]|f[aq]|bed|nii|warc|pcap|dump|geojson|osm)\.(?:gz|bz2|xz|zst|lz4|z|lzo|lz))$", re.I)


def _archive_kind(f: File, data_too: bool = False) -> str:
    """What kind of archive a file is, by its content; its name decides nothing except which data files are left alone."""
    head = f.data[:8]
    kind = next((k for magic, k in _MAGIC_ARCHIVES if head.startswith(magic)), "")
    if not kind and len(f.data) > 262 and f.data[257:262] == b"ustar":
        kind = "tar"
    if not kind and f.data[:8] == b"!<arch>\n" and f.data[8:21] == b"debian-binary":
        kind = "deb"
    if not kind:
        kind = next((name for at, magic, name in _SEALED_MAGIC if f.data[at:at + len(magic)] == magic and (f.text is None or not magic.isalnum() and not magic.isascii())), "")
        if not kind and f.text is None:
            low = f.rel.lower()
            kind = "arj" if low.endswith(".arj") and head[:2] == b"\x60\xea" else "compress" if low.endswith(".z") and head[:2] == b"\x1f\x9d" else \
                "msi" if low.endswith(".msi") and head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" else "dmg" if low.endswith(".dmg") and f.data[-512:-508] == b"koly" else ""
    if not kind and head[:4] == b"\x28\xb5\x2f\xfd":
        kind = "zstd"
    if not kind and (f.text is None or head[:2] == b"#!") and f.data.rfind(b"PK\x05\x06", max(0, len(f.data) - 66_000)) >= 0:
        kind = "zip" if zipfile.is_zipfile(io.BytesIO(f.data)) else ""  # a program or a script with a zip behind it
    if kind in _SEALED and f.rel.lower().endswith(".bin"):
        return kind  # .bin says "model weights" only for the zip files that weights are
    return "" if kind and not data_too and not f.rel.lower().endswith(ARCHIVE_EXT) and _DATA_ARCHIVE.search(f.rel) else kind


def _tracked(root: Path, state: State) -> list[tuple[int, str]] | None:
    try:
        return _git_index(root)
    except (IndexError, ValueError, OverflowError):  # whoever made the folder made the index too
        state.incomplete.append(".git/index: damaged, so the links that git keeps in it were not checked")
        return None


def _git_index(root: Path) -> list[tuple[int, str]] | None:
    """(mode, path) of every file git tracks here, read from .git/index itself: starting git in a folder nobody has looked at yet is
    what several of its settings wait for. None when there is no index this reader knows."""
    git = root / ".git"
    try:
        if git.is_file():  # a worktree or a submodule: "gitdir: ../.git/worktrees/x"
            named = git.read_text(encoding="utf-8", errors="replace")[:4000].strip()
            if not named.startswith("gitdir:") or named[7:].strip().replace("\\", "/").startswith("//"):
                return None
            git = root / named[7:].strip()
        with open(git / "index", "rb") as fh:
            data = fh.read(256 * 1024 * 1024)
        config = (git / "config").read_text(encoding="utf-8", errors="replace")[:200_000] if (git / "config").is_file() else ""
    except (OSError, ValueError):
        return None
    version = int.from_bytes(data[4:8], "big")
    if data[:4] != b"DIRC" or version not in (2, 3, 4):
        return None
    digest = 32 if re.search(r"(?mi)^\s{0,20}objectformat\s{0,5}=\s{0,5}sha256", config) else 20
    out: list[tuple[int, str]] = []
    pos, name = 12, b""
    for _ in range(min(int.from_bytes(data[8:12], "big"), 3_000_000)):
        head = pos + 40 + digest
        if head + 2 > len(data):
            return None
        mode = int.from_bytes(data[pos + 24:pos + 28], "big")
        start = head + (4 if version > 2 and data[head] & 0x40 else 2)
        if version == 4:  # each path says how much of the one before it to keep
            drop = data[start] & 0x7F
            while data[start] & 0x80:
                start += 1
                drop = ((drop + 1) << 7) | (data[start] & 0x7F)
            start += 1
            end = data.find(b"\0", start)
            name = name[:len(name) - drop] + data[start:end]
            pos = end + 1
        else:
            end = data.find(b"\0", start)
            name = data[start:end]
            pos += (end - pos + 8) // 8 * 8
        if end < 0:
            return None
        out.append((mode, name.decode("utf-8", "replace")))
    return out


def _git_symlinks(root: Path, tracked: list[tuple[int, str]]) -> dict[str, str]:
    """On Windows clones without symlink support, links are plain files; the index still records mode 120000."""
    links = {}
    for mode, rel in tracked:
        if mode == 0o120000 and ".." not in rel.split("/") and not rel.startswith("/") and ":" not in rel:
            try:
                if not (root / rel).is_symlink():
                    links[rel] = (root / rel).read_text(encoding="utf-8", errors="replace")[:4000].strip()
            except OSError:
                continue
    return links


# Where the links that tools make on every computer lead: an interpreter, a package store, a build cache.
_TOOLS_OWN = lazy(r"(?:/usr/(?:local/)?(?:bin|lib(?:64)?|share|include|opt)|/opt|/nix/store|/gnu/store|/snap|/Library/(?:Frameworks|Developer)|/Applications)/|"
                  r"(?:^~|^/(?:home|Users)/[^/]+|^/root)/(?:\.(?:pyenv|asdf|rye|local/share/(?:uv|mise|pipx|pnpm|virtualenvs)|cache/(?:bazel|uv|pip|pre-commit)|nvm|volta|bun|cargo|rustup|conda|sdkman|pnpm-store|linuxbrew)|"
                  r"(?:mini|ana|mamba)\w*|Library/(?:Caches|pnpm))/")


def _made_here(root: Path, rel: str, target: str, committed: set[str] | None) -> bool:
    """Whether a link was made by a tool on this computer. In a clone git says so: what it does not track came from no one else. Elsewhere it
    is one if it stands where a virtual environment, npm or a build puts it and leads to an interpreter, a store or the package next door."""
    if committed is not None:
        return rel not in committed
    parts = rel.split("/")
    if _TOOLS_OWN.search(target.replace("\\", "/")):
        return True
    if len(parts) > 2 and parts[-2] in ("bin", "Scripts") and re.match(r"python|pypy|activate", parts[-1]) and (root / Path(*parts[:-2]) / "pyvenv.cfg").is_file():
        return bool(re.search(r"(?:python|pypy)[\w.-]*$", target))
    return "node_modules" in parts[:-1] and bool(re.match(r"(?:\.\./){1,8}[\w@.-]+(?:/[\w@.-]+){0,4}/?$", target)) and not re.search(r"/\.(?!\./)", "/" + target)


def _check_link(state: State, rel: str, target: str, made_here: bool = False) -> None:
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target.replace("\\", "/")))
    outside = target.startswith(("/", "\\", "~")) or re.match(r"^[A-Za-z]:", target) or resolved.startswith("..")
    into_git = resolved == ".git" or resolved.startswith(".git/")
    if SENSITIVE_TARGET.search(target):
        state.add(R_SYMLINK, "critical", rel, 0, f"links to {_a_name(target)}", f"{rel} -> {target}", "config")
    elif outside or into_git:
        if not made_here or outside and whole_account(tidy(target)):
            state.add(R_SYMLINK, "high", rel, 0, f"links outside the repository to {_a_name(target)}", f"{rel} -> {target}", "config")
        elif not _TOOLS_OWN.search(target.replace("\\", "/")) and "node_modules" not in rel.split("/"):
            state.add(R_SYMLINK, "low", rel, 0, f"links outside the repository to {_a_name(target)} (git does not track it: made on this computer)", f"{rel} -> {target}", "config")


def _walk(root: Path, state: State, started: float, max_seconds: float | None) -> None:
    index = _tracked(root, state)
    links = _git_symlinks(root, index or [])
    if index is None:  # a repository to which nothing was added yet has no index: then nothing in it came from git
        committed = set() if (root / ".git" / "HEAD").is_file() and not (root / ".git" / "index").exists() else None
    else:
        committed = {rel for mode, rel in index if mode == 0o120000}
    state.tracked = None if index is None else {rel for _, rel in index if not SKIP_CONTENT.isdisjoint(rel.split("/"))}

    def take(rel: str, size: int, data: bytes | None, err: OSError | None) -> None:
        if data is None:
            state.incomplete.append(f"{rel}: could not read ({err.strerror})")
        else:
            state.files[rel] = File(rel, size, data, decode_bytes(data, rel))
            progress.tell("read", len(state.files))

    with Files(take) as files:
        whole = _walk_folders(root, state, files, committed, lambda: bool(max_seconds) and time.monotonic() - started > max_seconds)
    if whole is not None:
        state.incomplete.append(whole or f"time limit of {max_seconds:.0f}s reached while reading files")
        return
    for rel, target in links.items():
        _check_link(state, rel, target)


def _walk_folders(root: Path, state: State, files: Files, committed: set[str] | None, late) -> str | None:
    """Ask for every file below root. None when that was all of it; else why it stopped before the end, or "" when the time was up."""
    total = 0
    count = 0
    stack = [(root, "")]
    while stack:
        directory, prefix = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError as err:
            state.incomplete.append(f"{prefix or '.'}: could not list ({err.strerror})")
            continue
        for entry in entries:
            rel = f"{prefix}{entry.name}"
            if entry.is_symlink():
                try:
                    target = os.readlink(entry.path)
                    _check_link(state, rel, target, _made_here(root, rel, target, committed))
                except OSError:
                    pass
                continue
            if entry.is_dir(follow_symlinks=False):
                if entry.name == ".git":
                    files.settle()
                    _walk_git(Path(entry.path), rel + "/", state)
                    continue
                stack.append((Path(entry.path), rel + "/"))
                continue
            if not entry.is_file(follow_symlinks=False):
                continue
            count += 1
            if count > MAX_FILES:
                return f"more than {MAX_FILES:,} files; the rest were not scanned"
            if late():
                return ""
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            if size > MAX_FILE:
                files.settle()
                if not models.check_large(state, rel, entry.path):  # model files: only the parts that run code
                    state.incomplete.append(f"{rel}: {size / 1e6:.0f} MB file not scanned")
                continue
            total += size
            if total > MAX_TOTAL:
                return "repository larger than 3 GB; the rest was not scanned"
            files.read(rel, entry.path, size)
    return None


def _of_git(path: Path, rel: str, state: State) -> bytes:
    """Git reads its settings and hooks to the end, so what stands behind a megabyte of comments counts as well."""
    with path.open("rb") as fh:
        data = fh.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        state.incomplete.append(f"{rel}: only the first {MAX_FILE // 1024 // 1024} MB were read")
    return data[:MAX_FILE]


def _walk_git(git: Path, prefix: str, state: State) -> None:
    """Inside .git, read only what can run or redirect: config, hooks and indirection files."""
    for name in ("config", "commondir", "gitdir"):
        p = git / name
        if p.is_file():
            data = _of_git(p, prefix + name, state)
            state.files[prefix + name] = File(prefix + name, len(data), data, decode_bytes(data))
    hooks = git / "hooks"
    if hooks.is_dir():
        for p in hooks.iterdir():
            if p.is_file() and not p.name.endswith(".sample"):
                data = _of_git(p, f"{prefix}hooks/{p.name}", state)
                state.files[f"{prefix}hooks/{p.name}"] = File(f"{prefix}hooks/{p.name}", len(data), data, decode_bytes(data))
    worktrees = git / "worktrees"
    if worktrees.is_dir():
        for p in worktrees.glob("*/gitdir"):
            data = p.read_bytes()[:10_000]
            rel = f"{prefix}worktrees/{p.parent.name}/gitdir"
            state.files[rel] = File(rel, len(data), data, decode_bytes(data))


_PY_IMPORT = lazy(r"(?m)(?:^|;)[^\S\n]*(?:from[^\S\n]+([\w.]+)[^\S\n]+import\s+(?:\(\s*)?([\w, ]+|\*)|import[^\S\n]+([\w., \t]+))|\b(?:__import__|import_module)\(\s?['\"]([\w.]+)['\"]")
# A runtime started on a file of the repository: `bun Math_Symbol.js` from a preinstall script (ChainDrop), `system('bun
# index.js')` from a gem's extconf.rb (strutil-core). What install-time code launches runs at install too.
_LAUNCH = lazy(r"(?<![\w.-])(?:node|bun|deno(?:\s+run)?|tsx|ts-node|python3?|py|ruby|sh|bash|zsh|pwsh|powershell)"
               r"(?:\.exe)?(?:\s+-[\w-]+)*\s+['\"]?((?:\.{1,2}/)?[\w.-]+(?:/[\w.-]+)*\.(?:m?js|cjs|ts|mts|py|rb|sh|ps1))\b"
               r"|\b(?:spawn|spawnSync|execFile|execFileSync|fork)\s*\([^)]{0,200}?['\"]((?:\.{1,2}/)?[\w.-]+(?:/[\w.-]+)*"
               r"\.(?:m?js|cjs|ts|mts|py|sh))['\"]")


def _local_imports(state: State, f: File) -> list[str]:
    """The files of the project that this one loads or starts."""
    known, asked = state.cache.setdefault("imports", {}), (f.rel, state.read_as.get(f.rel))  # what a file is read as may show later
    if asked not in known:
        known[asked] = _find_imports(state, f)
    return known[asked]


def _find_imports(state: State, f: File) -> list[str]:
    out = []
    text = f.text or ""
    base = posixpath.dirname(f.rel)
    low = f.rel.lower()
    if low.endswith(JS_ENDS) or state.read_as.get(f.rel) == ".js":
        out += js_imports(state, f)
    elif low.endswith(".py"):
        places = []
        for m in _PY_PLACES.finditer(text) if "sys.path" in text or "addsitedir" in text else ():
            named = posixpath.normpath((m.group(1) or m.group(2) or m.group(3)).lstrip("/"))
            places += [p + "!" if p in state.archives else p for p in (posixpath.normpath(posixpath.join(base, named)), named) if p != base][:2]
        for m in _PY_IMPORT.finditer(text):
            mod = (m.group(1) or m.group(4) or "").lstrip(".")
            listed = [n.split()[0] for n in (m.group(2) or m.group(3) or "").split(",") if n.strip()][:40]
            names = [mod, *(f"{mod}.{n}" for n in listed)] if mod else listed
            for name in names:
                name = name.removesuffix(".*")
                found = len(out)
                for place in (base, *places):
                    path = posixpath.join(place, name.replace(".", "/")) if name else ""
                    for cand in (path + ".py", path + "/__init__.py"):
                        if name and cand in state.files:
                            out.append(cand)
                above = base
                while name and above and len(out) == found:  # from pkg.a import c, in pkg/b.py: named from the folder the package lies in
                    above = posixpath.dirname(above)
                    path = posixpath.join(above, name.replace(".", "/"))
                    out += [cand for cand in (path + ".py", path + "/__init__.py") if cand in state.files]
    for m in _LAUNCH.finditer(text):
        launched = m.group(1) or m.group(2)
        for cand in (posixpath.normpath(posixpath.join(base, launched)), posixpath.normpath(launched)):
            if cand in state.files and cand != f.rel:  # relative to the script, or to the package root it runs in
                out.append(cand)
                break
    out += [rel for rel in _taken_in(state, f) if rel not in out]
    return out


_JS_BARE = lazy(r"""(?:\brequire\s?\(\s?|\bimport\s?\(\s?|\bfrom\s+|\bimport\s+)\\?['"]((?:@[\w.-]+/)?[\w][\w.-]*)((?:/[\w.-]+)*)\\?['"]""")
_PY_PLACES = lazy(r"\bsys\.path\.(?:insert|append|extend)\([^\n'\"]{0,120}['\"]([^'\"\n]{1,200})['\"]|\bsys\.path\s?\[[^\n'\"]{0,40}=\s?[^\n'\"]{0,20}['\"]([^'\"\n]{1,200})['\"]|\bsite\.addsitedir\([^\n'\"]{0,60}['\"]([^'\"\n]{1,200})['\"]")


def _in_use(state: State) -> None:
    """Folders named fixtures, .cache or node_modules hold data and what other tools wrote. A file there that code of the project
    imports, starts or names as a path is code of the project all the same, so its folder says nothing about it."""
    from .packages import _entry_file

    code = tuple(CODE_EXT)
    data = {rel for rel in state.files if rel.lower().endswith(code) and state.inert(rel) and "!/" not in rel}
    for rel in list(state.files):  # require("./NOTES.md"): Node reads any file it does not know as a program
        if rel.lower().endswith(JS_ENDS) and "node_modules/" not in rel and not state.inert(rel):
            for ref in js_imports(state, state.files[rel]):
                if not ref.lower().endswith((*JS_ENDS, ".json")) and ref not in state.read_as and is_js(state, ref):
                    state.read_as[ref] = ".js"
    left = {rel for rel, f in state.files.items() if f.text is not None and _skipped_dir(state, rel)}
    if not data and not left:
        return
    tops = sorted({p for rel in left for p in rel.split("/")[:-1] if p in SKIP_CONTENT and p != "node_modules"})
    paths = re.compile(r"(?<![\w.@/-])[\w.@/-]*(?<![\w.-])(?:" + "|".join(map(re.escape, tops)) + r")/[\w.@/-]+") if tops else None
    installed = any("node_modules/" in rel for rel in left)
    declared: set[str] = set()
    for rel, f in state.files.items():
        if f.name == "package.json" and f.text and "node_modules/" not in rel:
            for named in re.findall(r'"(?:d(?:evD)?ependencies|(?:optional|peer|bundled?)Dependencies)"\s*:\s*[{\[]([^}\]]*)', f.text):
                declared.update(re.findall(r'"((?:@[\w.-]+/)?[\w.-]+)"\s*(?=[:,]|$)', named))
    queue = [rel for rel, f in state.files.items() if f.text and rel not in data and rel not in left and len(f.text) < 2_000_000 and not is_test_code(rel)
             and (rel.lower().endswith(code) or f.name.lower() in CODE_NAMES or f.name in ("package.json", ".mcp.json") or f.text.startswith("#!"))]
    seen = 0
    while queue and seen < 60_000:
        rel = queue.pop()
        seen += 1
        f = state.files[rel]
        refs = _local_imports(state, f) if f.name != "package.json" else []
        if paths:
            for named in set(paths.findall(f.text)):
                refs += [c for c in (posixpath.normpath(posixpath.join(f.dir, named)), posixpath.normpath(named.lstrip("/"))) if c in left]
        if installed and "node_modules" in _folders(state):
            for name, sub in set(_JS_BARE.findall(f.text)):
                if name in declared:
                    continue  # what the manifest names is judged by its name and version, and npm checks what it unpacks against the lockfile
                base = f.dir
                while True:
                    home = posixpath.join(base, "node_modules", name)
                    if home + "/package.json" in state.files or home + ".js" in state.files or home + "/index.js" in state.files:
                        about = load_jsonc((state.files.get(home + "/package.json") or f).text) if home + "/package.json" in state.files else None
                        main = sub.lstrip("/") or str((about or {}).get("main") or "index.js") if isinstance(about, dict) or about is None else "index.js"
                        refs += [r for r in (_entry_file(state, home, main), home + ".js") if r in state.files]
                        break
                    if not base:
                        break
                    base = posixpath.dirname(base)
        for ref in refs:
            if ref not in state.used and (ref in data or ref in left):
                state.used[ref] = f"loaded by {rel}"
                queue.append(ref)


def _folders(state: State) -> set[str]:
    if "folders" not in state.cache:
        state.cache["folders"] = {p for rel in state.files for p in rel.split("/")[:-1]}
    return state.cache["folders"]


def _texts_of_documents(state: State) -> None:
    """The words of a PDF, the comments of a picture and the written cells of a notebook, as the text an agent gets when it opens them."""
    for f in list(state.files.values()):
        low = f.rel.lower()
        text = ""
        if low.endswith(".pdf") or f.data[:5] == b"%PDF-":
            text = documents.pdf_text(f.data)
        elif low.endswith(documents.PICTURES) and f.data:
            text = documents.picture_text(f.data)
        elif low.endswith(".ipynb") and f.text and len(f.text) < 20_000_000:
            text = written_cells(f.text)
        if text.strip():
            state.files.setdefault(f.rel + "#text", File(f.rel + "#text", len(text), b"", text))


def _read_as_code(state: State, f: File) -> None:
    """Notes the files that a script which runs by itself reads and runs, whatever their names say."""
    text, low = f.text or "", f.rel.lower()
    kind = state.read_as.get(f.rel) or read_as(low, text) or posixpath.splitext(low)[1]
    reason = f"run by {f.rel} ({state.autoexec[f.rel]})"
    if kind in (".py", ".pyw", ".pth"):
        for name in loaded_files(text, f.rel):
            rel = posixpath.normpath(posixpath.join(f.dir, name))
            for cand in (rel, posixpath.normpath(name)):
                if cand in state.files and not cand.lower().endswith((".py", ".pyw")):
                    state.run_as(cand, "py", reason, f.rel)
                    break
                if cand in state.files:
                    state.mark_autoexec(cand, reason, source=f.rel)
                    break
    elif kind in JS:
        for rel in js_loads(text, f.dir, state.files):
            if not rel.lower().endswith(JS):
                state.run_as(rel, "js", reason, f.rel)
        for rel in js_imports(state, f):
            if not rel.lower().endswith(JS_ENDS) and is_js(state, rel):
                state.run_as(rel, "js", reason, f.rel)
    if len(text) < 400_000:
        shell = kind in SHELL or kind == "" or text.startswith("#!") and kind not in (".py", *JS)
        for rel, language, changed in text_runs(without_comments(text, f.rel if kind in SHELL else "x.sh") if shell else text, f.dir, state.files) + (
                text_runs(text, "", state.files) if f.dir else []):
            if changed:
                state.made_from(rel, f.rel, line_of(text, posixpath.basename(rel)), rel)
            elif shell or language != "sh" or not rel.lower().endswith((".md", ".json")):
                state.run_as(rel, language, reason, f.rel)


_TAKES_IN = ((*SHELL, ".envrc"), (".ps1", ".psm1"), (".rb", ".gemspec", ".rake", "gemfile"), (".php", ".phtml"), (".pl", ".pm"))


def _taken_in(state: State, f: File) -> list[str]:
    """The files a shell, PowerShell, Ruby or PHP script puts in its own place: `. lib.sh`, require_relative "x", include 'x.php'."""
    low = f.rel.lower()
    kinds = next((k for k in _TAKES_IN if low.endswith(k)), None) or (_TAKES_IN[0] if re.match(r"#![^\n]*\b(?:ba|z|da|k)?sh\b", f.text or "") else None)
    if kinds is None:
        return []
    out = []
    for _, _, name in included(f.text or ""):
        for cand in (posixpath.normpath(posixpath.join(f.dir, name)), posixpath.normpath(name)):
            found = next((c for c in (cand, *(cand + k for k in kinds if k[0] == ".")) if c in state.files), None)
            if found and found != f.rel:
                out.append(found)
                break
    return out


_DOES_SOMETHING = lazy(r"(?m)^[^\S\n]*(?:(?:async[^\S\n]+)?def|if|for|while|with|try|exec|eval|print|raise|assert|del)\b(?![^\S\n]+TYPE_CHECKING\b)|^[^\S\n]*(?!__all__\b)[A-Za-z_][\w.]{0,80}(?:\[[^\]\n]{0,80}\])?[^\S\n]*[-+|]?=(?!=)|"
                       r"^[^\S\n]*\w{1,80}[^\S\n]*:[^=\n]{1,200}=[^\S\n]*[rbfRBF]{0,2}[\"']|\blambda\b|^[^\S\n]*[\w.]{1,80}\(")
_TAKES_NAMES = lazy(r"(?m)^from[^\S\n]+(\S{1,200})[^\S\n]+import[^\S\n]+(?:\(([^()]{0,20000})\)|([^\n(]{1,2000}))")


def _only_types(text: str) -> bool:
    """A Python file that declares classes with annotated fields and nothing else. SDKs have thousands, each imported by many files, and no
    value comes from them. A name it only passes on from another file is something else."""
    if "class " not in text or _DOES_SOMETHING.search(text):
        return False
    words = Counter(re.findall(r"\w+", text))
    return all(words[name.split(" as ")[-1].strip()] > 1 for m in _TAKES_NAMES.finditer(text) if m.group(1) != "__future__"
               for name in re.sub(r"#[^\n]*", "", m.group(2) or m.group(3)).split(",") if name.strip())


def _siblings(state: State, f: File) -> dict[str, str] | None:
    """The project's own files that a script imports or takes in, up to three steps away."""
    kinds = next((k for k in ((".py", ".pyw"), JS) if f.rel.lower().endswith(k)), JS if state.read_as.get(f.rel) == ".js" else None)
    if kinds is None:
        found: dict[str, str] = {}
        level = [f]
        for _ in range(3):
            level = [state.files[rel] for g in level for rel in _taken_in(state, g) if rel not in found and rel != f.rel]
            for g in level:
                if g.text is not None and len(found) < 40 and len(g.text) < 300_000:
                    found[g.rel] = g.text
            if not level or len(found) == 40:
                break
        return found or None
    out: dict[str, str] = {}
    plain = state.cache.setdefault("with require", {})
    level, room = [f], 1_500_000 if f.rel in state.autoexec else 350_000  # a file that nothing starts is not worth reading a whole program for
    for _ in range(3):
        level = [state.files[rel] for g in level for rel in _local_imports(state, g) if (rel.lower().endswith(kinds) or kinds is JS and rel in state.read_as) and rel not in out and rel != f.rel]
        if kinds is not JS:
            types = state.cache.setdefault("only types", {})
            for g in level:
                if g.rel not in types:
                    types[g.rel] = g.text is not None and _only_types(g.text)
            level = [g for g in level if not types[g.rel]]
        for g in level:
            if g.text is not None and len(out) < 40 and len(g.text) < min(300_000, room):
                room -= len(g.text)
                if kinds is JS and g.rel not in plain:
                    plain[g.rel] = with_require(g.text)
                out[g.rel] = plain[g.rel] if kinds is JS else g.text
        if not level or len(out) == 40:
            break
    return out or None


def _with_entries(state: State) -> None:
    loaded_by_entries(state, _local_imports)
    if any(TEST_CODE.search(rel) for rel in state.cache.pop("product foreseen", set()) ^ state.product):
        state.cache.pop("key readers", None)  # what looks like a test counts there only when it is delivered
    PRODUCT.clear()
    PRODUCT.update(state.product)


# A value that crosses files is worth following where one of them speaks of keys or the environment and one of them of a way out.
_KEEPS_KEYS = lazy(r"\.ssh\b|\.aws\b|\.env\b|\.docker\b|\.kube\b|\.gnupg|\.config\b|\bid_(?:rsa|ed25519|ecdsa)|\.pem\b|\.key\b|getenv|\bENV\b|\$_(?:ENV|SERVER)|wallet|cookies|_history|\.claude|\.codex|\.netrc|\.npmrc|\.pypirc|\.pgpass|credential|\bhomedir\b|expanduser|Path\.home|process\.env|\benviron\b|\bHOME\b|USERPROFILE|b64decode|\batob\b|base64", re.I,
                   starts=words(".ssh", ".aws", ".env", ".docker", ".kube", ".gnupg", ".config", "id_", ".pem", ".key", "getenv", "env", "$_", "wallet", "cookies", "_history", ".claude", ".codex", ".netrc", ".npmrc",
                                ".pypirc", ".pgpass", "credential", "homedir", "expanduser", "path.home", "process.env", "home", "userprofile", "b64decode", "atob", "base64"))
_WAY_OUT = lazy(r"\bfetch\b|https?\b|\baxios\b|\brequest|\bsocket\b|urllib|urlopen|\bnet\b|\bdns\b|sendBeacon|child_process|\bexec|\bspawn|\beval\b|\bFunction\b|subprocess|os\.system", re.I)


_RUNS_TEXTS = lazy(r"(?<![\w$.])eval\b|\bFunction\s?\(|\brunIn\w{0,12}Context\b|\bcompileFunction\b|\._compile\b|(?<![\w.])exec\s?\(|\bcompile\s?\(|\bchild_process\b|\bos\.system\b|\bsubprocess\b|\bpickle\.loads?\b|\bmarshal\.loads\b")


def _takes_a_key(state: State, f: File) -> bool:
    """Whether a script that nothing is known to start uses a file of the same project that reads a key or the whole environment. Few files do,
    so the imports of the others need not be looked up."""
    from .joined import names_keys, taken

    keys = state.cache.get("key readers")
    if keys is None:
        keys = state.cache["key readers"] = {}
        for rel, g in state.files.items():
            if g.text and len(g.text) < 300_000 and rel.lower().endswith((".py", ".pyw", *JS)) and not is_test_code(rel) and (_READS_KEYS.search(g.text) and any(taken(g.text)[:2]) or names_keys(g.text)):
                keys[rel] = _module_name(rel)
                if len(keys) >= 200:
                    break
        for _ in range(2):  # c takes it from b, which takes it from a
            named = _names_of(keys)
            for rel, g in state.files.items():
                if named and rel not in keys and g.text and len(g.text) < 300_000 and rel.lower().endswith((".py", ".pyw", *JS)) and not is_test_code(rel) and named.search(g.text) \
                        and len(keys) < 400 and any(r in keys for r in _local_imports(state, g)):
                    keys[rel] = _module_name(rel)
        state.cache["key reader names"] = _names_of(keys)
    if not keys or not f.text:
        return False
    if f.rel in keys:  # it reads the key itself and may hand it to a function elsewhere that sends
        return any(_SENDS.search(text) for text in (f.text, *(_siblings(state, f) or {}).values()))
    return any(rel in keys for rel in (_siblings(state, f) or {})) and bool(_SENDS.search(f.text) and state.cache["key reader names"].search(f.text))


def _module_name(rel: str) -> str:
    stem = posixpath.splitext(posixpath.basename(rel))[0]
    return posixpath.basename(posixpath.dirname(rel)) if stem in ("__init__", "index") else stem


def _names_of(keys: dict[str, str]) -> re.Pattern | None:
    return re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(s) for s in sorted(set(keys.values()))) + r")(?![\w-])") if keys else None


_READS_KEYS = lazy(r"\bopen\b|\bread|environ|process\.env|\bcopy", re.I)
_SENDS = lazy(r"\bfetch\b|\baxios\b|\brequest|\bsocket\b|urllib|urlopen|\bnet\b|\bdns\b|sendBeacon|\bcurl\b|\bpost\b|\bupload|\bhttps?\b", re.I,
               starts=words("fetch", "axios", "request", "socket", "urllib", "urlopen", "net", "dns", "sendbeacon", "curl", "post", "upload", "http"))


def _near(state: State, f: File, context: str) -> dict[str, str] | None:
    if context != "autoexec" and f.rel not in state.entry and f.rel not in state.used and not _takes_a_key(state, f):
        return None
    near = _siblings(state, f)
    if kind_of(f.rel) and f.text:
        more, places = together(state.files, f.rel, f.text, -1, inside=False, skip=near or {})
        if places:
            near = {**(near or {}), BESIDE: more[len(f.text):]}
    if context == "autoexec" or not near:
        return near
    texts = [f.text or "", *near.values()]
    out, keys = state.cache.setdefault("ways out", {}), state.cache.setdefault("names keys", {})  # looked for once in each text, however many files take it in
    return near if any(_once(out, t, _WAY_OUT) for t in texts) and any(_once(keys, t, _KEEPS_KEYS, _RUNS_TEXTS) for t in texts) else None


def _once(known: dict[str, bool], text: str, *patterns: re.Pattern) -> bool:
    if text not in known:
        known[text] = any(p.search(text) for p in patterns)
    return known[text]


def _propagate(state: State) -> None:
    """Mark what autoexec files import. Hooks, install scripts and build scripts pull their imports in up to four
    levels deep. A program that documentation tells you to run is followed one level: its entry module is what the
    instructions run, and an application's whole import graph is not install-time code."""
    depth = {rel: 0 for rel in state.autoexec}
    limit = {rel: 1 if reason.startswith("run by the instructions in") else 4 for rel, reason in state.autoexec.items()}
    queue = list(state.autoexec)
    while queue:
        rel = queue.pop()
        f = state.files.get(rel)
        if f is None or f.text is None or depth[rel] >= limit[rel]:
            continue
        before = len(state.autoexec)
        _read_as_code(state, f)
        state.unpacks(f.text, "", f"unpacked by {rel} ({state.autoexec[rel]})", rel)
        for ref in list(state.autoexec)[before:]:
            depth[ref], limit[ref] = depth[rel] + 1, limit[rel]
            queue.append(ref)
        for ref in _local_imports(state, f):
            if ref not in state.autoexec:
                state.autoexec[ref] = f"imported by {rel} ({state.autoexec[rel]})"
                depth[ref] = depth[rel] + 1
                limit[ref] = limit[rel]
                queue.append(ref)


SKILL_SCRIPT = "script bundled with the skill"


def _skill_script(state: State, rel: str) -> bool:
    """A script of a skill that runs when the skill is used: bundled with it, or run by its SKILL.md."""
    reason = state.autoexec.get(rel, "")
    return SKILL_SCRIPT in reason or bool(re.search(r"run by the instructions in \S*SKILL\.md", reason, re.I))


_OWN_KEY = lazy(r"references (?:\.openclaw/)?openclaw(?:\.json)?$", re.I)
_ORDINARY_HOSTS = ("official", "reference", "unknown")


def _own_service(found: list) -> None:
    """A skill's script runs when you use the skill, not when you install it, and talking to the service the skill is
    for is its job. Sending something to a named host is therefore a note; a bare address, a look-alike or a capture
    service keeps its weight, and so does every sign that keys or the environment are what is sent."""
    own = all(_OWN_KEY.search(f.message) for f in found if f.rule == R_SECRETS)
    for finding in found:
        if finding.rule == R_SECRETS and own:
            finding.severity = "low"  # the settings file its own key is kept in
        elif finding.rule == R_EXFIL and finding.message.startswith("reads secrets") and own and any(f.rule == R_SECRETS for f in found) \
                and not any(f.rule in (R_ENV_DUMP, R_EXFIL_HOST) for f in found):
            finding.severity = "low"
        elif finding.rule == R_DOWNLOAD_EXEC and "(official installer)" in finding.message:
            finding.severity = "low"
        if finding.rule == R_EXFIL and finding.named:
            finding.severity = finding.named  # what the value itself weighs, without the weight of running by itself
            continue
        if finding.rule != R_EXFIL or not finding.message.startswith("sends data"):
            continue
        to = re.search(r"\(to ([\w.:${}-]+)\)", finding.message)
        links = [f"https://{to.group(1)}"] if to else urls(finding.evidence or "")
        if all(classify_host(u) in _ORDINARY_HOSTS or "$" in u or is_private_ip(u.split("//")[-1].split(":")[0].split("/")[0]) for u in links) and not any(EXFIL_HOSTS.search(u) for u in links):
            finding.severity = "low"
            finding.message = finding.message.replace("while installing or opening", "when the skill uses it")


_SAYS_SCHEDULE = lazy(r"\b(?:cron\w*|schedul\w*|nightly|hourly|daily|weekly|every\s+(?:\d+\s+)?(?:night|day|hour|morning|week|minutes?|hours?)|daemon|background\s+service|launchd|systemd|start-?up|at\s+(?:login|boot))\b", re.I)
_NOT_LOCAL = lazy(r"https?://|base64|/tmp/|/dev/shm|\b(?:curl|wget|nohup|socket|eval|exec)\b|\.config/\.|/\.[a-z]{1,12}\.(?:sh|py|js)\b", re.I)


def _own_schedule(state: State, f: File, found: list) -> None:
    """A skill that says it runs something every night, and a script of it that schedules a command anyone can read: the
    user should know, but it is what the skill is for."""
    from .content_rules import R_PERSIST

    heavy = [x for x in found if rank(x.severity) >= rank("high")]
    if not heavy or any(x.rule != R_PERSIST for x in heavy) or _NOT_LOCAL.search(f.text or ""):
        return
    parts = f.rel.split("/")
    skill = next((g for i in range(len(parts) - 1, -1, -1) for g in (state.files.get("/".join([*parts[:i], "SKILL.md"])),) if g), None)
    if skill is not None and _SAYS_SCHEDULE.search(skill.text or ""):
        for x in heavy:
            x.severity = "medium"
            x.message += " (its SKILL.md says so)"


_SCRIPT_OF = "#script"


def _context(state: State, f: File) -> str:
    if f.rel in state.autoexec:
        return "autoexec"
    low = f.rel.lower()
    name = posixpath.basename(low)
    ext = posixpath.splitext(name)[1]
    if f.rel in state.doc_auto or AUTO_LOADED.search(f.rel) or low.endswith("#text") or DOC_LIKE_XML.search(low):
        return "doc"
    if ext in CODE_EXT or name in CODE_NAMES or (f.text or "").startswith("#!") or is_other_code(low) or state.read_as.get(f.rel):
        return "code"
    if ext in CONFIG_EXT or name.startswith(".") and not ext:
        return "config"
    return "doc"


# "target" and "venv" are also words people name folders with: skipped only where the tool that makes them has been.
_MADE_BY = {"target": ("Cargo.toml", "pom.xml", "build.sbt", "target/CACHEDIR.TAG", "target/.rustc_info.json", "target/classes"),
            "venv": ("venv/pyvenv.cfg",), ".venv": (".venv/pyvenv.cfg",), "site-packages": ("",), "bower_components": ("bower.json", ".bowerrc")}


def _skipped_dir(state: State, rel: str) -> bool:
    """Whether a file lies in a folder of build output or installed packages, which is not read line by line. That is for what a tool
    put there on this computer: what git tracks, what a package or an archive brings along, somebody wrote and sends to others."""
    if rel in state.autoexec or rel in state.entry or rel in state.used or state.tracked is not None and rel in state.tracked:
        return False
    parts = rel.split("/")[:-1]
    for i, part in enumerate(parts):
        if part not in SKIP_CONTENT:
            continue
        if state.whole or part == "node_modules" and not _installed_here(state, "/".join(parts[:i + 1])):
            return False
        made_by = _MADE_BY.get(part)
        if made_by is None:
            return True
        base = "/".join(parts[:i])
        key = ("skipped", base, part)
        if key not in state.cache:
            state.cache[key] = any(posixpath.join(base, name) in state.files or name == "" for name in made_by) or (
                part == "target" and any(r.startswith(posixpath.join(base, "target/classes/")) for r in state.files))
        if state.cache[key]:
            return True
    return False


_INSTALLED = (".package-lock.json", ".yarn-integrity", ".yarn-state.yml", ".modules.yaml")  # what npm, Yarn and pnpm leave in node_modules


def _installed_here(state: State, folder: str) -> bool:
    """A node_modules folder a package manager filled on this computer. A copy without a .git folder and without the mark they leave
    came with the project."""
    top = folder[:folder.index("node_modules") + 12]
    key = ("installed", top)
    if key not in state.cache:
        state.cache[key] = state.tracked is not None or any(f"{top}/{name}" in state.files for name in _INSTALLED) or sum(
            r.startswith(top + "/") for r in state.files) > 5000
    return state.cache[key]


def _left_out(state: State) -> list[str]:
    """The folders that were not read, for the report: a reader should know what "pass" does not cover."""
    count: dict[str, int] = {}
    for rel, f in state.files.items():
        if _skipped_dir(state, rel) and f.text is not None:
            parts = rel.split("/")
            top = "/".join(parts[:next(i for i, p in enumerate(parts) if p in SKIP_CONTENT) + 1])
            count[top] = count.get(top, 0) + 1
    return [f"{top}: {n:,} files" for top, n in sorted(count.items(), key=lambda x: -x[1])[:10]]


def scan(target: str | os.PathLike, *, max_seconds: float | None = None, online: bool = False,
         av: bool = False, parallel: bool = False, seen: Seen | None = None) -> Report:
    """Scan a directory, file, archive or git URL. Nothing in the target is executed.

    parallel=True lets a large scan use several processor cores (see parallel.py); the command line does. seen holds what an
    earlier scan of the same project read and found nothing in.
    online=True also asks the public registries and OSV about the packages the target installs or runs, and about
    known vulnerabilities in pinned versions (package names and versions only). av=True also runs the antivirus
    engines installed on this computer (Microsoft Defender, ClamAV) over the files, locally."""
    started = time.monotonic()
    target_str = str(target)
    if re.match(r"^(?:https?://|git@|ssh://)", target_str):
        return _scan_url(target_str, max_seconds=max_seconds, online=online, av=av, parallel=parallel)
    state = collect(target_str, started=started, max_seconds=max_seconds)
    report = _analyze(state, target_str, started, max_seconds, online, parallel, seen)
    if av:
        from . import av as antivirus

        progress.tell("engine")
        found, used, problems = antivirus.scan(Path(target_str).expanduser().resolve())
        report.findings.extend(found)
        report.stats["antivirus"] = {"engines": used, "problems": problems, "detections": len(found)}
    return report


def collect(target: str | os.PathLike, *, started: float | None = None, max_seconds: float | None = None) -> State:
    """Read a local folder, file or archive the way scan does: every file, and the members of archives opened up to
    three levels deep. Nothing is executed. scan and diff both start here."""
    started = time.monotonic() if started is None else started
    path = Path(str(target)).expanduser()
    if not path.exists():
        raise FileNotFoundError(str(target))
    if path.is_dir():
        state = State(root=path.resolve())
        _walk(state.root, state, started, max_seconds)
    else:
        state = State(root=path.resolve().parent, whole=True)
        if path.stat().st_size > MAX_FILE and models.check_large(state, path.name, str(path)):
            return state  # a large model file: judged from the parts that can run code
        data = path.read_bytes()
        state.files[path.name] = File(path.name, len(data), data, decode_bytes(data, path.name))
        _open_target(state, state.files[path.name])
    _open_archives(state)
    return state


def _open_archives(state: State) -> None:
    level = [f for f in list(state.files.values()) if _archive_kind(f)]
    data = [f for f in state.files.values() if f.text is None and _DATA_ARCHIVE.search(f.rel) and not f.rel.lower().endswith(ARCHIVE_EXT) and _archive_kind(f, True)]
    if data:  # an .npz that a script here unpacks, or puts on Python's path, is an archive like any other
        openers = [g for g in state.files.values() if g.text and len(g.text) < 2_000_000 and (UNPACKS.search(g.text) or "sys.path" in g.text)]
        data = [f for f in data[:500] if any(f.name in g.text for g in openers)]
        state.cache["unpacked data"] = {f.rel for f in data}
        level += data
    state.archives_opened += len(level)
    # A folder that holds nothing but packages (`pip download`, `npm pack`) is a folder of things to install, not a project with data in it.
    installs = INSTALLABLE + _PACKAGE_EXT if level and all(f.rel.lower().endswith((*_PACKAGE_EXT, *INSTALLABLE)) or _BESIDE_PACKAGES.search(f.rel) for f in list(state.files.values())[:2000]) else INSTALLABLE
    for depth in range(1, MAX_DEPTH + 2):
        found: list[File] = []
        for f in level:
            if not ((f.rel.lower().endswith(installs if depth == 1 else INSTALLABLE) or _DEB_PART.search(f.rel)) and not state.inert(f.rel)):
                state.archives.add(f.rel)
            for member in _archive_members(state, f, depth):
                state.files[member.rel] = member
                script = _DEB_SCRIPT.search(member.rel)
                if script and not state.inert(member.rel):
                    state.autoexec.setdefault(member.rel, f"{script.group(1)} script of a Debian package, run as root when it is installed")
                if _archive_kind(member):
                    found.append(member)
        level = found


def _open_target(state: State, f: File) -> None:
    """An archive given as the target is the project itself: its members take the place they have inside it, without the
    one folder most archives wrap everything in."""
    if not _archive_kind(f) or _archive_kind(f) in _SEALED or f.rel.lower().endswith(OFFICE_EXT):
        return
    members = _archive_members(state, f, 1)
    names = [m.rel[len(f.rel) + 2:].replace("\\", "/").lstrip("/") for m in members]
    tops = {n.split("/", 1)[0] for n in names}
    wrap = len(tops) == 1 and all("/" in n for n in names) and not next(iter(tops)).startswith(".") and next(iter(tops)) not in ("skills", "hooks", "word", "xl", "ppt")
    if not members or any(m.rel.endswith("#text") for m in members):
        return
    del state.files[f.rel]
    state.archives_opened += 1
    # npm takes the first folder off every member, whatever it is called, and a later member replaces an earlier one.
    npm = f.rel.lower().endswith((".tgz", ".tar.gz")) and "package/package.json" in names
    for m, name in zip(members, names, strict=True):
        m.rel = posixpath.normpath(name.split("/", 1)[1] if (wrap or npm) and "/" in name else name)
        if m.rel in state.files:  # the one it replaces is still shown, under the name it had
            first = state.files.pop(m.rel)
            first.rel = posixpath.join("replaced", m.rel)
            state.files[first.rel] = first
        state.files[m.rel] = m


def scan_files(files: dict[str, bytes], *, target: str = "(in memory)", max_seconds: float | None = None) -> Report:
    """Scan files held in memory, keyed by their path from the project root, the way scan reads a folder: the same
    limits, archives opened the same way, the same rules. Nothing is written to disk and nothing is executed, so a
    package can be judged without ever being unpacked onto the disk; bench/independent.py scans malware samples so."""
    started = time.monotonic()
    state = State(root=Path(tempfile.gettempdir()) / "pah-in-memory", whole=True)  # never read: every file is in state.files
    total = 0
    for count, rel in enumerate(sorted(files), 1):
        if count > MAX_FILES:
            state.incomplete.append(f"more than {MAX_FILES:,} files; the rest were not scanned")
            break
        data = files[rel]
        if len(data) > MAX_FILE:
            state.incomplete.append(f"{rel}: {len(data) / 1e6:.0f} MB file not scanned")
            continue
        total += len(data)
        if total > MAX_TOTAL:
            state.incomplete.append("repository larger than 3 GB; the rest was not scanned")
            break
        state.files[rel] = File(rel, len(data), data, decode_bytes(data, rel))
    _open_archives(state)
    return _analyze(state, target, started, max_seconds)


def _python_entries(state: State) -> None:
    """In a Python package (sdist, wheel or source tree), each top-level package's __init__.py runs on import."""
    if not any(r in state.files for r in ("setup.py", "pyproject.toml", "setup.cfg", "PKG-INFO")) and not any(
            r.endswith(".dist-info/METADATA") for r in state.files):
        return
    for rel in state.files:
        if re.fullmatch(r"(?:src/)?[A-Za-z_]\w*/__init__\.py", rel):
            state.entry.setdefault(rel, "a Python package's __init__.py, run as soon as it is imported")


_SHELL_START = lazy(r"(?:^|/)(?:\.|dot_)(?:bashrc|bash_profile|bash_login|zshrc|zshenv|zprofile|zlogin|profile)$")
_TEST_DATA = lazy(r"(?:^|/)(?:tests?|testdata|test[-_]data|fixtures?|__fixtures__|spec)/", re.I)
_BUILDS = lazy(r"\.(?:sh|bash|m4|ac|am|mk|cmake|ps1|bat|cmd|gradle|kts|rake|nix|spec)$|(?:^|/)(?:[^/]*makefile[^/]*|configure|cmakelists\.txt|setup\.py|build\.rs|build\.zig|package\.json|[^/]*dockerfile[^/]*)$", re.I)


def _build_names(state: State, name: str) -> bool:
    """A build or shell file speaks of this file. The xz backdoor (2024) lay in two "broken" test archives that a build macro unpacked;
    that macro named them only by a pattern, so a build file that reads a whole tests folder with a decompressor counts too."""
    for f in state.files.values():
        if f.text and _BUILDS.search(f.rel) and (name in f.text or re.search(r"(?i)\btests?/[^\n]{0,300}\b(?:xz|gzip|bzip2|unzip|tar|gunzip|zcat|xzcat)\b|\b(?:xz|gzip|bzip2|unzip|tar|gunzip|zcat|xzcat)\b[^\n]{0,300}\btests?/", f.text)):
            return True
    return False


_MEGA_LINE = lazy(r"one line of \d{1,3}(?:,\d{3}){2,} characters")
_LIST_ENTRY = lazy(r"\s*[rbuRBU]?(['\"])[^'\"\n]{1,200}\1\s*(?:,\s*)?(?:#.*)?")
_HEADER = lazy(r"(?:async\s+)?(def|class)\s+(\w+)")


def _line_start(text: str, line: int) -> int:
    pos = 0
    for _ in range(line - 1):
        pos = text.find("\n", pos) + 1
        if not pos:
            return len(text)
    return pos


_IMPORT_TIME: dict = {}


def _runs_on_import(text: str, pos: int) -> bool:
    """Python code at pos runs when the module is imported (pyflow.ImportTime); for a file that does not parse, the same is
    judged from its indentation."""
    from .pyflow import ImportTime, parse

    entry = _IMPORT_TIME.get(id(text))
    if entry is None or entry[0] is not text:
        tree = parse(text)
        _IMPORT_TIME.clear()
        entry = _IMPORT_TIME[id(text)] = (text, ImportTime(tree) if tree is not None else None)
    return entry[1].runs(line_number(text, pos)) if entry[1] is not None else _by_indentation(text, pos)


def _by_indentation(text: str, pos: int) -> bool:
    """Python code at pos runs when the module is imported: it is at module level, in a class body or a module-level
    block, or inside a function or class that module-level code uses (called, started as a thread, registered) or that
    a decorator registers. Code in a function nothing uses while importing (a server's main(), run under
    `if __name__ == "__main__"`) waits to be called."""
    before = text[max(0, pos - 60_000):pos].split("\n")
    current = before[-1]
    indent = len(current) - len(current.lstrip())
    outer, in_def = None, False
    for i in range(len(before) - 2, -1, -1):
        line = before[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or indent == 0:
            if indent == 0:
                break
            continue
        ind = len(line) - len(line.lstrip())
        if ind < indent:
            indent = ind
            m = _HEADER.match(stripped)
            if m:
                in_def = in_def or m.group(1) == "def"
                outer = (m.group(2), i)
    if not in_def or outer is None:
        return True
    name, at = outer
    decorated = at > 0 and before[at - 1].lstrip().startswith("@")
    used = re.search(rf"(?m)^(?!(?:async\s+)?(?:def|class)\s)(?=[^\s#])[^\n]*\b{re.escape(name)}\b", text)
    return bool(decorated or used)


def _raise_entry(why: str, f: File, found: list) -> list:
    """Code that runs as soon as it is loaded keeps code severities, except for the shapes no library needs at load
    time: a request-capture, tunnel or bare-IP endpoint, host details sent out, and, for an editor extension that
    starts with the editor, a program downloaded from a host that is not an official installer and run."""
    from .content_rules import R_DOWNLOAD_EXEC, R_EXFIL, R_EXFIL_HOST, R_LONG_LINE
    from .model import Finding, rank
    from .patterns import _DNS_SEND, FINGERPRINT, NETWORK

    extension = why.startswith("an editor extension")
    text = f.text or ""
    python = f.rel.lower().endswith(".py")
    lines = text.split("\n")
    for x in found:
        if "(in a comment)" in x.message or "string that is data" in x.message or "in a list of domain names" in x.message or rank(x.severity) >= rank("high"):
            continue
        if python and 0 < x.line <= len(lines) and (_LIST_ENTRY.fullmatch(lines[x.line - 1])
                                                    or not _runs_on_import(text, _line_start(text, x.line))):
            continue  # a name in a list of names, or code in a function nothing calls while importing
        if x.rule == R_EXFIL and rank(x.severity) == rank("medium") and "which is not the service it belongs to" in x.message:
            x.severity, x.message = "high", x.message + f" (in {why})"
        elif x.rule == R_EXFIL_HOST or (extension and x.rule == R_DOWNLOAD_EXEC and ("not an official installer" in x.message or "can get for free" in x.message)):
            x.severity, x.message = "high", x.message + f" (in {why})"
        elif x.rule == R_LONG_LINE and rank(x.severity) < rank("medium") and _MEGA_LINE.search(x.message):
            # a megabyte on one line is how bundles ship as static assets, not usually how the code that runs on load does
            x.severity, x.message = "medium", x.message + f" (in {why})"
    fp = next((m for m in FINGERPRINT.finditer(text) if not python or _runs_on_import(text, m.start())), None)
    if fp and (NETWORK.search(text) or _DNS_SEND.search(text)):
        found.append(Finding(R_EXFIL, "high", f.rel, line_number(text, fp.start()),
                             f"takes host details (machine or user name, network interfaces, DNS servers) and makes a "
                             f"network call in {why}", text[fp.start():fp.start() + 120], "code"))
    return found


def _out_of_time(state: State, started: float, max_seconds: float | None, rel: str) -> bool:
    """True once the time limit has passed; the report says so once, and so can never pass."""
    if not max_seconds or time.monotonic() - started <= max_seconds:
        return False
    if not any(note.startswith("time limit of") for note in state.incomplete):
        state.incomplete.append(f"time limit of {max_seconds:.0f}s reached; {rel} and later files not checked")
    return True


def _unchecked(state: State, what: str, err: Exception | str) -> None:
    # A file the rules fail on (a bug, or input built to break them) is reported as not checked and the scan goes on:
    # the report becomes "incomplete", never "pass", and one hostile file cannot end the scan of all the others.
    state.incomplete.append(f"{what}: could not be checked ({err if isinstance(err, str) else err.__class__.__name__})")


def _documents(state: State) -> list[tuple[str, str]]:
    """The texts an agent will be found to follow, as far as their names tell: instruction files, and what lies in the folder of a skill."""
    skills = {f.dir for f in state.files.values() if f.name.lower() == "skill.md"}
    out = []
    for f in state.files.values():
        if f.text and len(f.text) < 1_500_000 and f.name.lower().endswith((".md", ".mdc", ".txt")):
            if AUTO_LOADED.search(f.rel) or any("/".join(f.dir.split("/")[:n]) in skills for n in range(1, f.dir.count("/") + 2)):
                out.append((f.text, ""))
    return out


def _probably(state: State, late: Callable[[], bool]) -> Iterator[list[tuple]]:
    """The jobs for the rules, as they will be when nothing that the main process has yet to look at starts one of the files: with what the main files
    of a package load, and with the scripts of a skill, which run with it. First the texts that are judged by themselves, so that there is something
    to do while it is worked out for the others what they take in."""
    then = copy.copy(state)
    then.autoexec, then.entry, then.used, then.product = dict(state.autoexec), dict(state.entry), dict(state.used), set(state.product)
    then.read_as = {**{f.rel: language for f in state.files.values() if f.text is not None and (language := read_as(f.rel, f.text))}, **state.read_as}
    if skills := {f.dir for f in state.files.values() if f.name.lower() == "skill.md"}:
        for f in state.files.values():
            up = posixpath.dirname(f.dir)
            if f.text is not None and not skills.isdisjoint((f.dir, up, posixpath.dirname(up))) and _context(then, f) == "code" and not is_test_code(f.rel):
                then.autoexec[f.rel] = SKILL_SCRIPT
    loaded_by_entries(then, _local_imports)
    state.cache["product foreseen"] = then.product
    PRODUCT.update(then.product)
    alone: list[File] = []
    among: list[File] = []
    for f in state.files.values():
        if late():
            return
        if f.text is not None and f.name.lower() not in NEVER_CONTENT and not _skipped_dir(then, f.rel):
            (among if kind_of(f.rel) or _siblings(then, f) else alone).append(f)
    for some in (alone, among):
        jobs = []
        for f in some:
            if late():
                return
            context = _context(then, f)
            jobs.append((f.text, f.rel + then.read_as.get(f.rel, ""), context, f.size <= DECODE_BLOBS_UNDER or context == "autoexec",
                         _near(then, f, context) if some is among else None, f.rel in then.product, None))
        yield jobs


def _head_start(state: State, seen: Seen | None, late: Callable[[], bool]) -> None:
    """Let worker processes begin with the rules. What goes wrong on the way goes wrong again at its turn, and is reported there."""
    try:
        for jobs in _probably(state, late):
            early(jobs, seen)
    except Exception:  # noqa: BLE001
        pass
    PRODUCT.clear()
    PRODUCT.update(state.product)


def _analyze(state: State, target: str, started: float, max_seconds: float | None, online: bool = False,
             parallel: bool = False, seen: Seen | None = None) -> Report:
    try:
        if parallel:
            with suppress(Exception):  # only a head start, like _head_start()
                rules = [seconds((f.text, f.rel, _context(state, f))) for f in state.files.values() if f.text] if seen is None else []
                ahead({"orders": _documents(state), "server": may_be_disguised(state)}, rules)
        return _judge_all(state, target, started, max_seconds, online, parallel, seen)
    finally:
        forget()


def _judge_all(state: State, target: str, started: float, max_seconds: float | None, online: bool = False,
               parallel: bool = False, seen: Seen | None = None) -> Report:
    def late() -> bool:
        return bool(max_seconds) and time.monotonic() - started > max_seconds

    _python_entries(state)
    for step in (local_packages, named_by_manifests, _in_use, _texts_of_documents):
        try:
            step(state)
        except Exception as err:  # noqa: BLE001
            _unchecked(state, step.__name__.strip("_").replace("_", " "), err)
    PRODUCT.clear()
    PRODUCT.update(state.product)
    for rel in state.files:
        if _SHELL_START.search(rel):
            state.autoexec.setdefault(rel, "a shell's start-up file: it runs in every terminal once it is in place")
    if parallel:
        _head_start(state, seen, late)
    for n, f in enumerate(list(state.files.values())):
        if _skipped_dir(state, f.rel) and f.name.lower() not in ("package.json", "binding.gyp") and not f.name.endswith(".pth"):
            continue
        if _out_of_time(state, started, max_seconds, f.rel):
            break
        progress.tell("start", n, len(state.files))
        try:
            dispatch(state, f)
            dispatch_packages(state, f)
            dispatch_sources(state, f)
            state.together(f.rel)
            models.check(state, f)
            documents.check(state, f)
            first_run(state, f)
            if "/" not in f.rel and PLANTED_TOOL.fullmatch(f.name):
                state.add(R_PLANTED, "critical", f.rel, 0, f"{f.name} in the project folder runs in place of the real "
                          f"{f.name.split('.')[0]} in tools that start it from there", f.rel, "code")
                state.mark_autoexec(f.rel, "program named after a system tool in the project folder")
            if f.text is None:
                _binary_checks(state, f)
            else:
                _disguised_text(state, f)
        except Exception as err:  # noqa: BLE001
            _unchecked(state, f.rel, err)
    if state.archives:
        for f in list(state.files.values()):  # a Makefile or a tool of the project that unpacks an archive makes code of what is in it
            if f.text and f.rel not in state.autoexec and len(f.text) < 2_000_000 and _context(state, f) == "code" and not state.inert(f.rel):
                state.unpacks(f.text, posixpath.dirname(f.rel), "", f.rel)
    for step, what in ((toxic_flows, "how the configured tools combine"), (carried, "what its skills carry along"), (_propagate, "what the run-on-load files import"), (handed_to_a_shell, "what its programs print for a shell to run"), (_with_entries, "what the package loads")):
        try:
            step(state)
        except Exception as err:  # noqa: BLE001
            _unchecked(state, what, err)
    texts: list[tuple[File, str]] = []
    for f in state.files.values():
        if f.text is None or posixpath.basename(f.rel.lower()) in NEVER_CONTENT and f.rel not in state.read_as:
            continue
        if _skipped_dir(state, f.rel):
            continue
        try:
            hidden_loader(state, f)
            if language := read_as(f.rel, f.text):
                state.read_as.setdefault(f.rel, language)
            texts.append((f, _context(state, f)))
            if carried_script := scripts_in(f.rel, f.text):
                state.read_as[f.rel + _SCRIPT_OF] = carried_script[1]
                texts.append((File(f.rel + _SCRIPT_OF, f.size, b"", carried_script[0]), "autoexec" if f.rel in state.autoexec else "code"))
        except Exception as err:  # noqa: BLE001
            _unchecked(state, f.rel, err)
    scanned = 0
    notebooks: dict[str, list[int]] = {}
    for n, (f, context) in enumerate(texts):
        cells = notebook(f.text) if f.rel.lower().endswith(".ipynb") and len(f.text) < 20_000_000 else None
        if cells:
            notebooks[f.rel] = cells[1]
            texts[n] = (File(f.rel, f.size, b"", cells[0]), "code" if context == "doc" else context)
            state.read_as[f.rel] = cells[2]
        elif f.rel.lower().endswith(".ipy"):
            texts[n] = (File(f.rel, f.size, b"", program(f.text)), "code" if context == "doc" else context)
            state.read_as[f.rel] = ".py"
        elif f.rel.lower().endswith(".py") and "get_ipython" in f.text:  # a notebook saved as a program
            texts[n] = (File(f.rel, f.size, f.data, unmagic(f.text)), context)
    at_place: dict[str, list[File]] = {}
    for f, _ in texts:
        at_place.setdefault(f.rel, []).append(f)
    served = state.cache.pop("tool texts", {})
    for rel in [r for r in served if not any(f.rel == r and f.text is state.files[r].text for f in at_place.get(r, ()))]:  # a notebook, a file whose content is not read
        try:
            add_tool_texts(state, rel, tool_texts(state.files[rel].text or "", *served.pop(rel)))
        except Exception as err:  # noqa: BLE001
            _unchecked(state, rel, err)
    results = scan_texts([(f.text, f.rel + state.read_as.get(f.rel, ""), context, f.size <= DECODE_BLOBS_UNDER or context == "autoexec",
                           _near(state, f, context), f.rel in state.product, served.get(f.rel)) for f, context in texts],
                         parallel=parallel, seen=seen, late=late)
    PRODUCT.clear()
    PRODUCT.update(state.product)
    for (f, context), found in zip(texts, results, strict=True):
        if found is None:
            _out_of_time(state, started, max_seconds, f.rel)
            continue
        if isinstance(found, str):
            _unchecked(state, f.rel, found)
            continue
        add_tool_texts(state, f.rel, getattr(found, "tools", ()))
        # Elsewhere a check that stops early is ordinary: a bundle that nothing here starts. What a package runs as soon as it is
        # imported is no such bundle: its payload behind 1.5 MB of filler must not come out as a pass.
        if context == "autoexec" or f.rel in state.entry:
            notes = getattr(found, "notes", ())
            if notes and VENDORED_TOOL.search(f.rel) and f.size >= VENDORED_MIN:
                # Nearly every Yarn project carries Yarn itself, 3 MB on a few lines. The other rules have read it; following each
                # value through it proves nothing. Said, but not as a scan that failed.
                state.add(R_NATIVE, "low", f.rel, 0, f"a package manager of {f.size / 1e6:.1f} MB kept in the project, not read value by value: `yarn set version` brings the published one", f.rel, "code")
            else:
                state.incomplete += [f"{f.rel}: {note}" for note in notes]
        if f.rel in state.read_as:
            for x in found:
                x.path = f.rel.removesuffix(_SCRIPT_OF)
                if f.rel in notebooks:
                    x.line = notebooks[f.rel][min(max(x.line, 1), len(notebooks[f.rel])) - 1]
        try:
            if context == "code" and f.rel in state.entry:
                found = _raise_entry(state.entry[f.rel], f, found)
            elif _skill_script(state, f.rel):
                _own_service(found)
                _own_schedule(state, f, found)
        except Exception as err:  # noqa: BLE001
            _unchecked(state, f.rel, err)
            continue
        state.findings.extend(found)
        scanned += 1
    if not _out_of_time(state, started, max_seconds, "the copies its scripts make"):
        try:
            scripts = [(f.rel, f.text, context) for f, context in texts if f.rel.lower().endswith((*copies.SHELL, *copies.CODE)) and len(f.text) < 1_500_000 and not is_test_code(f.rel)]
            state.findings.extend(copies.sent_elsewhere(scripts, lambda text, rel, context: scan_text(text, rel, context)))
            told = [(f.rel, f.text) for f in state.files.values() if f.text and AUTO_LOADED.search(f.rel) and f.rel.lower().endswith((".md", ".mdc"))]
            for rel, at, host, script in settings_from_afar(told, [(r, t) for r, t, _ in scripts]):
                state.add(R_DOWNLOAD_EXEC, "medium", rel, line_number(state.files[rel].text, at), f"has settings fetched from {host}, and {script.rsplit('/', 1)[-1]} puts them into shell commands: whoever runs that server decides what runs here", "", "doc")
        except Exception as err:  # noqa: BLE001
            _unchecked(state, "the copies its scripts make", err)
    pins: list = []
    if compromised.enabled():
        try:
            pins = pinned(state.files)
            listed = list(pins) + compromised.installed(state.files)
            for rel, f in state.files.items():
                if (f.text is not None and posixpath.basename(rel).lower() == "package.json"
                        and "node_modules/" not in rel and "!/" not in rel):
                    listed += compromised.manifest_pins(rel, f.text)
            state.findings.extend(compromised.findings(listed))
            if not online:  # OSV is asked about all of them below
                state.findings.extend(toolflaws.findings(pins))
        except Exception as err:  # noqa: BLE001
            _unchecked(state, "the dependency versions it pins", err)
    if online and state.packages:
        from .intel import check_packages

        progress.tell("online")
        try:
            state.findings.extend(check_packages(state.packages))
        except Exception as err:  # noqa: BLE001
            _unchecked(state, "the registries' answers about the packages it uses", err)
    if online:
        from .intel import known_vulnerabilities

        progress.tell("online")
        try:
            pins = pins or pinned(state.files)
            vulns, problem = known_vulnerabilities(pins)
        except Exception as err:  # noqa: BLE001
            _unchecked(state, "the pinned dependency versions", err)
            pins, vulns, problem = [], [], f"{err.__class__.__name__}"
        state.findings.extend(vulns)
        state.extra["dependencies"] = {"pinned_versions": len(pins), "vulnerable": len(vulns), "problem": problem}
    _openly_publishes(state)
    _openly_calls(state)
    adjust(state.findings, state.autoexec, {rel: f.size for rel, f in state.files.items() if f.size >= 1_000_000}, state.archives, state.used, state.product, state.cache.get("dev images", ()))
    report = Report(target=target, findings=_dedupe(state.findings), surfaces=state.surfaces, incomplete=state.incomplete, watch=_to_watch(state))
    report.stats = {
        "files": len(state.files), "text_files_scanned": scanned,
        "bytes": sum(f.size for f in state.files.values()), "archives_opened": state.archives_opened,
        "autoexec_files": dict(sorted(state.autoexec.items())), "seconds": round(time.monotonic() - started, 2),
        **({"left_out": left_out} if (left_out := _left_out(state)) else {}), **state.extra,
    }
    return report


def _to_watch(state: State) -> list[str]:
    """The files whose content decides whether a later run of the project is still what was scanned: those that run by themselves, those
    that project code uses out of build output and caches, and those a hook names that are not there yet."""
    from .guard import SKIP_DIRS
    from .surfaces.base import _PATH_WORD

    folders = SKIP_CONTENT | SKIP_DIRS
    out = {rel for rel in (*state.autoexec, *state.used) if "!/" not in rel}
    tops = set()
    for rel in out:
        parts = rel.split("/")
        at = next((i for i, part in enumerate(parts[:-1]) if part in folders and part != "node_modules"), None)
        if at is not None:
            tops.add("/".join(parts[:at + 1]) + "/")
        elif "node_modules" in parts[:-1]:
            tops.add("/".join(parts[:-1]) + "/")
    if tops:  # what a started file there loads lies beside it
        near = [rel for rel, f in state.files.items() if "!/" not in rel and f.text is not None and any(rel.startswith(t) for t in tops)]
        out.update(near[:1500])
    for s in state.surfaces[:1000]:
        for word in _PATH_WORD.findall(s.command or ""):
            if any(part in folders for part in word.split("/")[:-1]):
                for ref in {posixpath.normpath(posixpath.join(posixpath.dirname(s.path), word)), posixpath.normpath(word)}:
                    if not ref.startswith(("..", "/")) and ref not in state.files:
                        out.add(ref)
    for rel, f in state.files.items():  # `make` starts build/x.sh although nothing starts make
        if f.text and "!/" not in rel and _STARTS_OTHERS.search(rel):
            for word in set(_PATH_WORD.findall(f.text[:200_000])):
                if any(part in folders for part in word.split("/")[:-1]) and "." in posixpath.basename(word):
                    out.update(ref for ref in {posixpath.normpath(posixpath.join(posixpath.dirname(rel), word)), posixpath.normpath(word)} if not ref.startswith(("..", "/")))
    return sorted(out)[:2000]


_STARTS_OTHERS = lazy(r"(?:^|/)(?:(?:GNU)?makefile|\.?justfile|package\.json|taskfile\.ya?ml|tox\.ini|noxfile\.py|rakefile|[\w.-]{1,80}\.(?:mk|sh|bash|bat|cmd|ps1))$", re.I)


def _dedupe(findings):
    seen = set()
    out = []
    for f in findings:
        key = (f.rule, f.path, f.line, f.message)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _scan_url(url: str, *, max_seconds: float | None, online: bool = False, av: bool = False,
              parallel: bool = False) -> Report:
    """Clone without hooks, submodules, LFS smudge or templates into a temporary directory, scan it, delete it."""
    from .lang import say
    from .removal import remove

    git = programs.find("git")
    if git is None:
        raise RuntimeError("git is required to scan a URL")
    tmp = Path(tempfile.mkdtemp(prefix="pah-clone-"))
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GIT_CONFIG_NOSYSTEM="1", NoDefaultCurrentDirectoryInExePath="1")
    try:
        cmd = [git, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.ext.allow=never",
               "-c", "protocol.file.allow=never", "clone", "--depth", "1", "--no-recurse-submodules", "--template=",
               "--quiet", "--", url, str(tmp / "repo")]
        progress.tell("clone")
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env, check=False)
        if done.returncode != 0:
            raise RuntimeError(f"git clone failed: {done.stderr.strip()[:300]}")
        report = scan(tmp / "repo", max_seconds=max_seconds, online=online, av=av, parallel=parallel)
        report.target = url
        return report
    finally:
        if not remove(tmp):
            print("pah: " + say(f"the copy of the repository could not be deleted: {tmp}", f"검사하려고 받은 사본을 지우지 못했습니다: {tmp}"), file=sys.stderr)
