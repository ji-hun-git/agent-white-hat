"""Compare two versions of a package, repository, extension or skill, and report what the newer one does that the older
one did not.

Two research methods meet here. Chainguard's malcontent compares the capabilities of two releases: a compromised update
shows up as network, credential or process access in code that did not have it, or as a new install hook or a new
dependency in a patch release. LastPyMile (Vu et al., ESEC/FSE 2021), and Google's OSS Rebuild after it, compare a
published package with its source repository: code that exists only in the package, or differs from the source, is
where build-time backdoors such as xz-utils' hid.

OLD and NEW can each be a folder or an archive (.tgz, .whl, .zip, .vsix, .crate, .gem), so `pah diff` covers two
releases, and with --source a checkout of the source at a tag against the package published from it. The verdict counts
only what is new: findings the old version did not have (by rule, file and line content, so moved lines stay quiet),
capabilities gained by code that runs on its own (PAH-D001), with --source, code that runs on its own and is not in the
source (PAH-D002), and packages it newly needs (PAH-D003). A line that stayed and now leads to another address is new.
"""
from __future__ import annotations

import ast
import hashlib
import json
import posixpath
import re
import time
from pathlib import Path

from .capabilities import CAPABILITIES, RISKY, dependencies, of_file
from .content_rules import R_DOWNLOAD_EXEC, R_EXFIL, R_EXFIL_HOST, R_NET_AUTO
from .hosts import classify_host, is_local, registrable, urls
from .lang import of_message
from .lazyre import lazy
from .lexspans import without_comments
from .model import Finding, Report, rank, rule, shown
from .names import known, normalize, popular
from .outline import Row, Section, counted
from .scan import _analyze, collect

REFS = ("https://github.com/chainguard-dev/malcontent",
        "https://2021.esec-fse.org/details/fse-2021-papers/61/LastPyMile-identifying-the-discrepancy-between-sources-"
        "and-packages", "https://blog.google/security/introducing-oss-rebuild-open-source/")
R_GAINED = rule(
    "PAH-D001", "New version gives code that runs on its own a new capability",
    "Code that runs at install, at build or when a folder opens gained something the previous version could not do: "
    "an install hook, network access, credential reads, starting programs, decoding hidden data. Compromised releases "
    "look like this: ChainDrop and Shai-Hulud added a preinstall script that downloads a runtime and steals tokens, and "
    "arrayref 0.3.10 added a dependency whose build script fetched a payload.",
    "Read the new code before installing the update, and compare the package with its source at the same tag "
    "(pah diff --source <checkout> <package>). Stay on the previous version until the change is explained.",
    attack=("T1195.002",), owasp=("LLM03",), refs=REFS)
R_NOT_IN_SOURCE = rule(
    "PAH-D002", "Package has code that runs on its own and is not in its source",
    "The published package contains, or changes, a file that runs at install, at build or at every interpreter start, "
    "and the source repository at the same tag does not have it. Backdoors added at release time live there: the "
    "xz-utils build script, LiteLLM's .pth files, the swapped @subql/common archive.",
    "Do not install this version. Report it to the maintainers and the registry; use the previous release.",
    attack=("T1195.002",), owasp=("LLM03",), refs=REFS)

R_NEW_DEPENDENCY = rule(
    "PAH-D003", "New version brings in a package the previous one did not need",
    "A dependency added in a release that should only fix bugs, or one that the published package has and its source does "
    "not, is how several hijacked packages carried their payload: the package itself stays clean, and the code comes with "
    "the new name.",
    "Look at the added package before updating: who publishes it, since when, and why this release needs it. pah audit reads it.",
    attack=("T1195.001",), owasp=("LLM03",), refs=REFS)

# Files packaging tools write, which never exist in a source tree and change with every release.
GENERATED = lazy(r"(?:^|/)(?:[^/]+\.dist-info|[^/]+\.egg-info|__pycache__|\.git)/|(?:^|/)(?:PKG-INFO|RECORD|WHEEL|"
                 r"METADATA|INSTALLER|REQUESTED|\.cargo_vcs_info\.json|Cargo\.toml\.orig|\.npmignore)$")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _names(rels: list[str], target_is_file: bool) -> dict[str, str]:
    """Each path as the other side would name it: without the archive given as the target and without a single top
    folder (package/ in npm tarballs, name-1.2.3/ in sdists), so a folder and an archive of it line up."""
    names = {}
    # An archive given as the target is opened as the project; only an office document keeps its members inside it.
    sealed = target_is_file and sum("!/" not in rel for rel in rels) == 1 and len(rels) > 1
    for rel in rels:
        if sealed:
            if "!/" not in rel:
                continue  # the document itself
            names[rel] = rel.split("!/", 1)[1]
        else:
            names[rel] = rel
    firsts = {p.split("/", 1)[0] for p in names.values()}
    if len(firsts) == 1 and names and all("/" in p for p in names.values()):
        names = {rel: p.split("/", 1)[1] for rel, p in names.items()}
    return names


def _key(f: Finding, name: dict[str, str]) -> tuple[str, str, str]:
    evidence = " ".join((f.evidence or "").split()) or "".join(c for c in f.message if not c.isdigit())
    return f.rule, name.get(f.path, f.path), evidence


_ONLY_PREPARE = lazy(r"^\W{0,3}(?:prepare|prepublish\w*|prepack|postpack)\b")
_VERSION = lazy(r"(?m)^[^\S\n]*(?:\"version\"\s*:\s*|version\s*=\s*)[\"'](\d+)\.?(\d+)?")


def _same_line(old_files: dict, new_files: dict, path: str) -> bool:
    """Whether the release only claims to fix bugs: the first two numbers of its version are those of the old one, or nothing says
    what the version is."""
    folder = posixpath.dirname(path)
    for name in (path, *(posixpath.join(folder, n) for n in ("package.json", "pyproject.toml", "Cargo.toml", "setup.py", "setup.cfg"))):
        was, now = (_VERSION.search((side[name].text or "")[:200_000]) if name in side else None for side in (old_files, new_files))
        if was and now:
            return was.groups() == now.groups()
    return True


def _strangers(text: str, before: str) -> list[str]:
    """Addresses that are new in a file and belong to nobody known."""
    known = set(urls(before))
    return [u for u in dict.fromkeys(urls(text)) if u not in known and not is_local(u) and classify_host(u) in ("unknown", "raw-ip", "plain-http", "lookalike")]


_WHERE = lazy(r"https?://(?:[^/@\s]*@)?([\w.-]+)(?::\d+)?(?:/([\w.~-]+))?", re.I)
# Hosts where anybody can have an account: the account says whose the file is.
_SHARED = lazy(r"(?:^|\.)(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|codeberg\.org|huggingface\.co|amazonaws\.com|storage\.googleapis\.com|sourceforge\.net|jsdelivr\.net|unpkg\.com|gitee\.com|sr\.ht)$", re.I)
_ABOUT = {"repository", "homepage", "bugs", "funding", "author", "contributors", "maintainers", "license", "publishConfig", "description", "keywords", "$schema", "readme", "man"}


def _origins(path: str, text: str) -> dict[str, str]:
    """Whose servers a file names: host, or host/account where many people share one -> the address as it stands there."""
    if posixpath.basename(path.lower()) == "package.json":
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return {}
        text = json.dumps({k: v for k, v in data.items() if k not in _ABOUT}) if isinstance(data, dict) else ""
    else:
        text = without_comments(text, path)
    out: dict[str, str] = {}
    for m in _WHERE.finditer(text[:3_000_000]):
        host = m.group(1).lower()
        if is_local(m.group()) or "." not in host:
            continue
        if _SHARED.search(host):
            if not m.group(2) or host in ("api.github.com",):
                continue
            host = re.sub(r"^(?:raw|objects|codeload|www)\.", "", host).replace("githubusercontent.com", "github.com") + "/" + m.group(2).lower()
        out.setdefault(host, text[m.start():m.start() + 100].split()[0].strip("\"'`,;)"))
    return out


# Files a build writes over: the version, and nothing else, changes in them.
_STAMPED = lazy(r"(?:^|/)_{0,2}(?:version|about|build_info|buildinfo|git_version)_{0,2}\.(?:py|js|mjs|cjs|rb)$", re.I)
_PLAIN_CODE = (".py", ".pyw", ".rb", ".js", ".mjs", ".cjs", ".php", ".lua", ".sh", ".pl", ".ps1")


def _only_calls_setup(path: str, text: str) -> bool:
    if posixpath.basename(path) != "setup.py" or len(text) > 100_000:
        return False
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    return all(isinstance(n, (ast.Import, ast.ImportFrom, ast.Assign, ast.Expr, ast.If)) for n in tree.body) and len(calls) < 4 \
        and all((getattr(c.func, "id", "") or getattr(c.func, "attr", "")) in ("setup", "find_packages", "find_namespace_packages") for c in calls) \
        and all((getattr(n, "module", None) or n.names[0].name).split(".")[0] in ("setuptools", "distutils") for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom)))


def _same_code(a: str, b: str) -> bool:
    """Equal but for line ends, blank lines, and lines that only tell the version or the date."""
    def lines(text: str) -> list[str]:
        return [s for s in (line.strip() for line in text.splitlines()) if s and not re.fullmatch(r"(?:#|//|\*|/\*).*|[^\n]{0,60}\b_{0,2}(?:version|date|revision|commit|build)\w{0,8}\b[^\n(]{0,80}", s, re.I)]

    return a == b or lines(a) == lines(b)


def diff(old: str, new: str, *, source: bool = False, max_seconds: float | None = None) -> Report:
    """What NEW does that OLD did not. With source=True, OLD is the source and NEW the package built from it.
    Nothing in either is executed."""
    started = time.monotonic()
    sides = []
    for target in (old, new):
        state = collect(target, started=started, max_seconds=max_seconds)
        report = _analyze(state, str(target), started, max_seconds)
        names = _names(list(state.files), Path(str(target)).expanduser().is_file())
        files = {names[rel]: f for rel, f in state.files.items() if rel in names}
        auto = {names[rel] for rel in state.autoexec if rel in names}
        entry = {names[rel] for rel in state.entry if rel in names} - auto
        read_as = {names[rel]: end for rel, end in state.read_as.items() if rel in names}
        sides.append((report, names, files, auto, entry, read_as))
    (old_rep, old_names, old_files, _, _, old_as), (new_rep, new_names, new_files, new_auto, new_entry, new_as) = sides
    rel_of = {p: rel for rel, p in new_names.items()}

    comparable = lambda paths: sorted(p for p in paths if not GENERATED.search(p) or p.lower().endswith((*_PLAIN_CODE, ".pth", ".so", ".pyd", ".dll")) and "/.git/" not in f"/{p}")  # noqa: E731
    added = comparable(set(new_files) - set(old_files))
    removed = comparable(set(old_files) - set(new_files))
    changed = comparable(p for p in set(new_files) & set(old_files)
                         if _sha(new_files[p].data) != _sha(old_files[p].data))

    seen_before: dict[tuple, int] = {}
    for f in old_rep.findings:
        seen_before[_key(f, old_names)] = max(seen_before.get(_key(f, old_names), 0), rank(f.severity))
    # The same line can come to mean something else: the address it uses stands two lines above. What weighs more now is new.
    findings = []
    moved: dict[str, list[str]] = {}
    for f in new_rep.findings:
        path = new_names.get(f.path, f.path)
        if rank(f.severity) > seen_before.get(_key(f, new_names), -1):
            findings.append(f)
        elif rank(f.severity) >= rank("medium") and f.rule in (R_DOWNLOAD_EXEC, R_EXFIL, R_EXFIL_HOST, R_NET_AUTO) and path in old_files and path in new_files:
            if path not in moved:
                moved[path] = _strangers(new_files[path].text or "", old_files[path].text or "")
            if moved[path]:
                f.message += f" (the file names a new address: {moved[path][0][:80]})"
                findings.append(f)
    caps, new_deps, unlike = [], {}, []
    everywhere: dict[str, str] = {}
    for path, f in old_files.items():
        if f.text and "http" in f.text and (path.lower().endswith((*_PLAIN_CODE, ".ts", ".json", ".toml", ".cfg", ".rs", ".go")) or posixpath.basename(path) in ("Makefile", "Dockerfile")):
            everywhere.update(_origins(path, f.text))
    for path in added + changed:
        f = new_files[path]
        before = of_file(path + old_as.get(path, ""), old_files[path].data, old_files[path].text) if path in old_files else {}
        after = of_file(path + new_as.get(path, ""), f.data, f.text)
        runs = path in new_auto or "install-time" in after
        rel = rel_of.get(path, path)
        manifest = posixpath.basename(path.lower()) == "package.json" or path.lower().endswith(".gemspec")
        if source and runs and f.text is not None and (not manifest or after.get("install-time") !=
                                                       before.get("install-time")):
            # Publishing tools rewrite manifests (versions, workspace ranges): only their install hooks count.
            what = "is not in the source" if path not in old_files else "differs from the source"
            made = path not in old_files and _only_calls_setup(path, f.text) and not set(after) & RISKY  # Poetry and Flit write one into the archive
            findings.append(Finding(R_NOT_IN_SOURCE, "low" if made else "high", rel, 0, f"{path} runs on its own and {what}",
                                    after.get("install-time", ""), "autoexec"))
        if source and not runs and path not in old_files and GENERATED.search(path) and f.text and f.text.strip():
            findings.append(Finding(R_NOT_IN_SOURCE, "medium", rel, 0, f"{path} is a program among the files that describe the package, where no build puts one", f.text.strip()[:100], "code"))
        if source and not runs and path in old_files and f.text and path.lower().endswith(_PLAIN_CODE) and old_files[path].text is not None and not _same_code(old_files[path].text, f.text) \
                and not (_STAMPED.search(path) and not set(after) - set(before)):
            unlike.append(path)
        if not source and (runs or after.get("install-time")) and path in old_files and f.text and ("network" in after or manifest):
            fresh = {who: url for who, url in _origins(path, f.text).items() if who not in everywhere and registrable(who.split("/")[0]) not in {registrable(w.split("/")[0]) for w in everywhere if "/" not in w}}
            if fresh:
                who, url = next(iter(fresh.items()))
                findings.append(Finding(R_GAINED, "medium", rel, f.text.count("\n", 0, max(0, f.text.find(url[:60]))) + 1, f"what runs when it is installed now names a place it did not before: {who[:90]}", url[:120], "autoexec"))
        deps = dependencies(path, f.text) - dependencies(path, old_files[path].text if path in old_files else None)
        if deps and path in old_files:
            new_deps[path] = sorted(deps)
            line = f.text.count("\n", 0, max(0, f.text.find(min(deps)))) + 1
            if source:  # a package is built from its source: what it needs stands there too
                findings.append(Finding(R_NEW_DEPENDENCY, "high", rel, line, "needs what its source does not: " + ", ".join(sorted(deps)[:8]), "", "config"))
            elif _same_line(old_files, new_files, path) or any(" (taken from " in d for d in deps):
                eco = "npm" if path.lower().endswith("package.json") else "cargo" if path.lower().endswith("cargo.toml") else "gem" if path.lower().endswith(".gemspec") else "pypi"
                strange = sorted(d for d in deps if " (taken from " in d or normalize(d, eco) not in popular(eco))
                findings.append(Finding(R_NEW_DEPENDENCY, "medium" if strange else "low", rel, line, "now needs " + ", ".join((strange or sorted(deps))[:8]) + ", in a release that keeps its version line", "", "config"))
            else:
                eco = "npm" if path.lower().endswith("package.json") else ""
                few = sorted(d for d in deps if eco and normalize(d, eco) not in known(eco))
                if few:
                    findings.append(Finding(R_NEW_DEPENDENCY, "low", rel, line, "now needs " + ", ".join(few[:8]) + ", which few people use", "", "config"))
        gained = {c: ev for c, ev in after.items() if c not in before or (c == "install-time" and ev != before.get(c))}
        lost = sorted(set(before) - set(after))
        if not gained and not lost:
            continue
        caps.append({"path": path, "status": "added" if path not in old_files else "changed", "runs_on_its_own": runs,
                     "gained": gained, "lost": lost})
        if source:
            continue  # a package always adds to its source; D002 above judges what matters
        if "install-time" in gained:
            # `prepare` runs in a checkout and for whoever installs it from git, not for those who install the published package.
            only_prepare = manifest and not re.search(r"\"(?:pre|post)?install\"", gained["install-time"]) and bool(_ONLY_PREPARE.search(gained["install-time"]))
            findings.append(Finding(R_GAINED, "low" if only_prepare else "medium", rel, 0, f"now runs when installed or built: "
                                    f"{gained['install-time']}", gained["install-time"], "autoexec"))
        risky = sorted(set(gained) & RISKY)
        if not runs and path in new_entry and f.text and "network" in gained | (after if set(gained) & RISKY else {}):
            to = _strangers(f.text, (old_files[path].text or "") if path in old_files else "")
            if to:
                findings.append(Finding(R_GAINED, "medium", rel, f.text.count("\n", 0, f.text.find(to[0])) + 1, f"code that every user of the package loads now talks to {to[0][:80]}", gained.get("network", to[0][:120]), "code"))
        if runs and risky:
            findings.append(Finding(R_GAINED, "medium", rel, 0, "code that runs on its own now "
                                    + ", ".join(CAPABILITIES[c] for c in risky), gained[risky[0]], "autoexec"))

    if unlike:
        findings.append(Finding(R_NOT_IN_SOURCE, "medium", rel_of.get(unlike[0], unlike[0]), 0, f"{len(unlike)} file{'s' if len(unlike) > 1 else ''} of the package differ{'' if len(unlike) > 1 else 's'} from the source: "
                                + ", ".join(unlike[:8]) + ("" if len(unlike) < 9 else ", ...") + ". A build that changes them would explain it, and so would a checkout at another tag", "", "code"))
    old_surfaces = {(s.kind, old_names.get(s.path, s.path), s.trigger) for s in old_rep.surfaces}
    report = Report(target=f"{old} -> {new}", findings=findings,
                    surfaces=[s for s in new_rep.surfaces
                              if (s.kind, new_names.get(s.path, s.path), s.trigger) not in old_surfaces],
                    incomplete=old_rep.incomplete + new_rep.incomplete)
    report.stats = {
        "diff": {"old": str(old), "new": str(new), "mode": "source" if source else "versions",
                 "old_verdict": old_rep.verdict, "new_verdict": new_rep.verdict,
                 "files": {"added": len(added), "removed": len(removed), "changed": len(changed),
                           "same": len(comparable(set(new_files) & set(old_files))) - len(changed)},
                 "added": added, "removed": removed, "changed": changed, "capabilities": caps,
                 "new_dependencies": new_deps},
        "files": len(new_files), "seconds": round(time.monotonic() - started, 2),
    }
    return report


def section(report: Report, lang: str = "en") -> Section:
    """The changes behind the verdict, for people."""
    d, ko = report.stats["diff"], lang == "ko"
    n, was, now = d["files"], d["old_verdict"].upper(), d["new_verdict"].upper()
    if ko:
        first, second = ("소스", "패키지") if d["mode"] == "source" else ("이전 버전", "새 버전")
        intro = ", ".join(f"{word} 파일 {n[k]:,}개" for k, word in (("added", "생긴"), ("changed", "바뀐"), ("removed", "없어진"), ("same", "그대로인")) if n[k]) + f". 하나씩 검사하면 {first} {was}, {second} {now}입니다."
    else:
        first, second = ("source", "package") if d["mode"] == "source" else ("old version", "new version")
        told = [(n[k], word) for k, word in (("added", "added"), ("changed", "changed"), ("removed", "removed"), ("same", "the same")) if n[k]]
        intro = ", ".join(f"{counted(m, 'file') if not i else f'{m:,}'} {word}" for i, (m, word) in enumerate(told)) + f". Checked alone, the {first} is {was} and the {second} {now}."
    rows = []
    for c in d["capabilities"]:
        gained, lost = ([of_message(CAPABILITIES[x], lang) for x in c[k]] for k in ("gained", "lost"))
        said = ("새 파일" if ko else "new file") if c["status"] == "added" else ("바뀐 파일" if ko else "changed file")
        said += (", 저절로 실행됨" if ko else ", runs on its own") if c["runs_on_its_own"] else ""
        if gained:
            said += (". 새로 하는 일: " if ko and c["status"] == "changed" else ". 하는 일: " if ko else ". Now it also " if c["status"] == "changed" else ". It ") + ", ".join(gained)
        if lost:
            said += (". 더는 하지 않는 일: " if ko else ". Not any more: ") + ", ".join(lost)
        rows.append(Row(shown(c["path"]), said))
    if not rows and (n["added"] or n["changed"]):
        rows.append(Row(said="이전에 없던 일을 하게 된 파일은 없습니다." if ko else "No file does something it did not do before."))
    for path, deps in d["new_dependencies"].items():
        rows.append(Row(shown(path), ("새 의존성: " if ko else "new dependencies: ") + shown(", ".join(deps))))
    told = {c["path"] for c in d["capabilities"]}
    if others := [p for p in d["added"] if p not in told]:
        more = len(others) - 15
        said = (("다른 새 파일: " if told else "새 파일: ") if ko else ("other new files: " if told else "new files: ")) + shown(", ".join(others[:15]))
        rows.append(Row(said=said + ((f" 그리고 {more:,}개 더" if ko else f" and {more:,} more") if more > 0 else "")))
    return Section("바뀐 것" if ko else "What changed", intro, rows)
