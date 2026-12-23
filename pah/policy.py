"""Where a file sits changes what a finding in it means.

Content rules look at one file at a time. This pass looks at where each finding is and adjusts its severity:

  inert data      test fixtures, snapshots and members of archives committed to the repository are data. Nothing
                  runs them unless an entry point refers to them, and then they are marked as autoexec and left alone.
  CI pipelines    workflows run on the CI provider's machines, not on yours. They matter to maintainers (pah still
                  lists them), but they do not change whether cloning, opening or installing is safe for you.
  container build Dockerfile steps run inside the image being built, not on your machine.
  vendored tools  .yarn/releases and similar bundles are whole package managers. File-wide co-occurrence signals
                  (environment plus network somewhere in 3 MB) say nothing there; line-level indicators still count.
  plain config    structured files no handler recognised are not executed; content rules there are capped at low.

Rules about the files themselves (disguised binaries, bytecode without source, links, archive tricks) are never
adjusted: the xz-utils backdoor lived in test fixtures.
"""
from __future__ import annotations

import re

from .hosts import classify_host, host_of, urls
from .lazyre import lazy
from .model import Finding, rank

FIXTURE = lazy(
    r"(?:^|/)(?:fixtures?|__fixtures__|test[-_]?fixtures|testdata|test[-_]data|__snapshots__|snapshots?|testcases|"
    r"test[-_]cases|cassettes|goldens?|corpus|corpora|__mocks__)/", re.I)
TEST_CODE = lazy(
    r"(?:^|/)(?:tests?|__tests__|spec|specs|testing|e2e|evals?)/|(?:^|/)[^/]+[._-](?:tests?|specs?|evals?)\.[a-z]+$"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|(?:^|/)[^/]+_test\.(?:go|py|rs|rb)$", re.I)
CI = lazy(
    r"(?:^|/)\.github/(?:workflows|actions)/|(?:^|/)\.gitlab-ci\.ya?ml$|(?:^|/)\.gitlab/ci/|(?:^|/)\.circleci/"
    r"|(?:^|/)azure-pipelines[^/]*\.ya?ml$|(?:^|/)\.azure-pipelines/|(?:^|/)\.travis\.ya?ml$|(?:^|/)bitbucket-pipelines\.ya?ml$"
    r"|(?:^|/)\.buildkite/|(?:^|/)\.drone\.ya?ml$|(?:^|/)appveyor\.ya?ml$|(?:^|/)cloudbuild\.ya?ml$|(?:^|/)jenkinsfile$"
    r"|(?:^|/)\.woodpecker(?:\.ya?ml|/)|(?:^|/)\.cirrus\.ya?ml$", re.I)
CONTAINER = lazy(r"(?:^|/)(?:[^/]*\.)?(?:dockerfile|containerfile)(?:\.(?!(?:[cm]?[jt]sx?|pyw?|sh|bash|zsh|ps1|bat|cmd|rb|pl|php|lua)$)[^/]*)?$", re.I)
VENDORED_TOOL = lazy(r"(?:^|/)\.yarn/(?:releases|plugins|sdks)/|(?:^|/)\.pnp\.c?js$|(?:^|/)\.pnp\.loader\.mjs$", re.I)

NEVER_ADJUSTED = {"PAH-F001", "PAH-F002", "PAH-F003", "PAH-F005"}
CI_COMPROMISE = {"PAH-I010"}
HIDDEN_TEXT = {"PAH-T001", "PAH-T002", "PAH-T003", "PAH-T005", "PAH-T008"}
FILE_WIDE = ("reads secrets or the environment and makes network requests", "sends data out while installing or opening",
             "serializes the environment", "network call in code that runs automatically",
             "suspicious code is gated on CI, date or platform", "network code gated on a date",
             "network code that runs only in CI or after a set date")


# Folders agents load by their place. What a skill or a rule there is called says nothing about it: a skill named
# "fixtures" is loaded like any other. A fixtures folder inside that skill is data again.
_LOADED = lazy(r"((?:[^/]+/)*?)\.(?:claude|cursor|codex|agents?|gemini|windsurf|opencode|kiro|openclaw|factory|augment|continue|roo|clinerules|github|vscode)/"
               r"(?:(?:skills|agents?|commands?|rules|prompts|hooks|plugins|workflows|steering|extensions|instructions)/)?(?:[^/]+/)?"
               r"|((?:(?!tests?/|testing/|examples?/)[^/]+/)?)skills/[^/]+/", re.I)


def _fixture(rel: str) -> bool:
    if not FIXTURE.search(rel):
        return False
    own = _LOADED.match(rel)
    return own is None or bool(FIXTURE.search(own.group(1) or own.group(2) or "") or FIXTURE.search(rel[own.end():]))


def archive_of(rel: str, archives=None) -> str | None:
    """The archive a member was read from. archives: the archives opened, so that a folder whose name ends in "!" is not
    taken for one."""
    if "!/" not in rel:
        return None
    if archives is None:
        return rel.split("!/", 1)[0]
    pos = rel.find("!/")
    while pos >= 0:
        if rel[:pos] in archives:
            return rel[:pos]
        pos = rel.find("!/", pos + 1)
    return None


def inert_path(rel: str, archives=None) -> bool:
    """Test fixtures and archive members: data unless an entry point refers to them."""
    return archive_of(rel, archives) is not None or _fixture(rel)


PRODUCT: set[str] = set()  # the files of the scan under way that a package delivers and loads, whatever their names say


def is_test_code(rel: str) -> bool:
    return bool(TEST_CODE.search(rel)) and rel not in PRODUCT and not _fixture(rel)


def category(rel: str, autoexec: dict, archives=None, used=(), product=()) -> str | None:
    # What an install script, a hook or a task hands to an interpreter runs on this machine, whatever its name or folder says.
    if rel in autoexec or rel in product:
        return None
    if CI.search(rel):
        return "ci"
    if CONTAINER.search(rel):
        return "container"
    archive = archive_of(rel, archives)
    if archive is not None:
        return None if archive in autoexec or rel in used else "inert"
    if _fixture(rel) and rel not in used:
        return "inert"
    return None


# A document is a zip file that an agent or a person opens as one text; a compressed model is loaded without being unpacked first.
_DOCUMENT_ARCHIVE = lazy(r"\.(?:docx|docm|xlsx|xlsm|pptx|pptm|odt|ods|odp|epub)$", re.I)
_LOADED_PACKED = lazy(r"\.(?:gz|bz2|xz|lzma|z|nemo|mar|tar|tgz)$", re.I)


def _opened_whole(f: Finding, archives=None) -> str | None:
    """How severe a finding in an archive may be although nothing here unpacks it; None: as severe as it is."""
    archive = archive_of(f.path, archives)
    if archive is None or _fixture(f.path):
        return "low"
    if _DOCUMENT_ARCHIVE.search(archive) and f.rule in ("PAH-C011", *HIDDEN_TEXT):
        return None
    if f.rule in ("PAH-M001", "PAH-M005"):
        return None if _LOADED_PACKED.search(archive) and "!/" not in archive else "medium"
    return "low"


CODE_HOST = lazy(r"(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|gitlab\.com|codeberg\.org|bitbucket\.org|sourceforge\.net|huggingface\.co)$", re.I)


def _cap(severity: str, limit: str) -> str:
    return limit if rank(severity) > rank(limit) else severity


NOTES = {"inert": "test fixture or archive member: data that nothing here runs",
         "ci": "CI pipeline: runs on the CI provider's machines, not yours",
         "container": "container build step: runs inside the image, not on your machine",
         "vendored": "vendored package-manager release: whole-file signals are expected in a bundle this size",
         "config": "structured file that nothing here executes"}


VENDORED_MIN = 1_000_000  # real Yarn releases and PnP maps are megabytes; a small "release" is just a script


def adjust(findings: list[Finding], autoexec: dict, sizes: dict | None = None, archives=None, used=(), product=(), dev_images=()) -> None:
    sizes = sizes or {}
    for f in findings:
        if f.rule in NEVER_ADJUSTED:
            continue
        cat = category(f.path, autoexec, archives, used, product)
        before = f.severity
        if cat != "inert" and f.message.startswith("speaks to an AI agent"):
            continue  # an agent reads tables, results and pipelines like everything else
        if cat == "inert":
            limit = _opened_whole(f, archives)
            f.severity = _cap(f.severity, limit) if limit else f.severity
        elif cat == "ci":
            if f.rule in CI_COMPROMISE and not inert_path(f.path, archives):
                continue  # a workflow that steals the repository's secrets means the repository itself is compromised
            f.severity = _cap(f.severity, "medium" if f.rule in HIDDEN_TEXT else "low")
        elif cat == "container":
            if f.rule not in HIDDEN_TEXT:
                # A build that runs a script anybody on the way can change, or one from a bare address, ends up in what you ship.
                # So does one that runs what a site nobody knows answers. A release at a code host is how such steps are written.
                careless = f.rule == "PAH-C001" and ("over plain HTTP" in f.message or "look-alike domain, raw IP" in f.message or any(
                    classify_host(u) == "unknown" and not CODE_HOST.match(host_of(u)) for u in urls(f.evidence or "")))
                # One that sends keys away, or hidden code in the image you work in yourself, is worth a look.
                yours = f.path in dev_images and f.rule in ("PAH-C002", "PAH-C003", "PAH-C015")
                f.severity = _cap(f.severity, "medium" if f.rule in ("PAH-C007", "PAH-C004") or careless or yours else "low")
        elif VENDORED_TOOL.search(f.path) and sizes.get(f.path, 0) >= VENDORED_MIN and f.message.startswith(FILE_WIDE):
            cat = "vendored"
            f.severity = _cap(f.severity, "low")
        elif f.context == "config" and f.rule.startswith("PAH-C") and f.rule != "PAH-C043":
            # Configuration that runs something is handled by a handler, whose findings carry the autoexec context.
            # What is left (results, data, settings of tools nothing here starts) only describes commands. A whole
            # download-and-run in the settings of a tool no handler knows is worth a look all the same.
            cat = "config"
            f.severity = _cap(f.severity, "medium" if f.rule == "PAH-C001" and f.path.count("/") <= 2 or f.rule == "PAH-C007" and "spelled to look like" in f.message else "low")
        if f.severity != before:
            f.message += f" ({NOTES[cat]})"
