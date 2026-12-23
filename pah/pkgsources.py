"""Where a project's packages come from, for the package managers whose files say so beside the names: Go, Cargo, Bundler, Composer,
NuGet, Maven, Gradle, SwiftPM, pub and setup.py. And the code that MSBuild compiles while it builds.
"""
from __future__ import annotations

import re

from .content_rules import R_DOWNLOAD_EXEC
from .hosts import classify_host, host_of, is_local, registrable
from .indicators import is_private_ip
from .lazyre import lazy
from .model import rank
from .packages import R_REGISTRY_CFG, R_URL_DEP
from .patterns import scan_text
from .surfaces.base import File, State, load_jsonc, load_toml
from .text import line_number

# Code hosts, and the package repositories that many projects name beside the default one.
_CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht", "googlesource.com", "dev.azure.com", "visualstudio.com", "gitee.com", "gitea.com", "salsa.debian.org", "gitlab.freedesktop.org", "gitlab.gnome.org"}
_REPOSITORIES = {
    "maven.org", "apache.org", "gradle.org", "google.com", "googleapis.com", "sonatype.org", "sonatype.com", "jitpack.io", "spring.io", "jboss.org", "jetbrains.com", "jetbrains.space", "kotlinlang.org", "clojars.org", "confluent.io", "cloudera.com",
    "fabricmc.net", "minecraftforge.net", "neoforged.net", "papermc.io", "eclipse.org", "oracle.com", "java.net", "jcenter.bintray.com", "bintray.com", "typesafe.com", "scala-sbt.org", "mapbox.com", "linphone.org", "jfrog.io", "jfrog.org",
    "packagist.org", "packagist.com", "drupal.org", "wpackagist.org", "magento.com", "nuget.org", "myget.org", "azure.com", "windows.net", "visualstudio.com", "microsoft.com", "powershellgallery.com", "dotnet.microsoft.com", "telerik.com", "devexpress.com",
    "rubygems.org", "github.com", "githubusercontent.com", "gems.contribsys.com", "gemfury.com", "fury.io", "sidekiq.org", "gitlab.com", "crates.io", "rsproxy.cn", "ustc.edu.cn", "aliyun.com", "tencent.com", "huaweicloud.com", "npmmirror.com",
    "cloudsmith.io", "amazonaws.com", "redhat.com", "pub.dev", "dart.dev", "flutter-io.cn", "swift.org", "swiftpackageindex.com", "nvidia.com", "pytorch.org", "goproxy.io", "goproxy.cn", "golang.org", "gopkg.in", "pkg.dev", "unity.com", "modrinth.com",
}
_GO_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "golang.org", "google.golang.org", "gopkg.in", "k8s.io", "sigs.k8s.io", "go.uber.org", "codeberg.org", "gitee.com", "sr.ht", "dev.azure.com", "cloud.google.com", "go.googlesource.com"}


def _weight(url: str, replaces: bool = False) -> str | None:
    """How much it says that packages come from here; replaces: a well-known name is taken from there instead of the usual place."""
    host = host_of(url if "://" in url else "https://" + url) or ""
    if not host or "$" in host or "{" in host or is_local(url if "://" in url else "https://" + url) or is_private_ip(host) or "." not in host or host.endswith((".local", ".internal", ".lan", ".corp", ".intranet")):
        return None
    kind = classify_host(url if "://" in url else "https://" + url)
    if kind in ("raw-ip", "lookalike"):
        return "high"
    if kind == "official" and not replaces or registrable(host) in _REPOSITORIES or host in _REPOSITORIES:
        return "low" if kind == "plain-http" and replaces else None
    if registrable(host) in _CODE_HOSTS or host in _CODE_HOSTS:
        return "low" if replaces else None
    if kind == "plain-http":
        return "high"
    return "high" if replaces else "medium"


def _tell(state: State, f: File, pos: int, url: str, what: str, replaces: bool = False, rule: str = R_REGISTRY_CFG, most: str = "") -> None:
    severity = _weight(url, replaces)
    if severity:
        if most and rank(severity) > rank(most) and classify_host(url) == "unknown":
            severity = most
        state.add(rule, severity, f.rel, line_number(f.text or "", max(0, pos)), f"{what} {url[:120]}", (f.text or "")[max(0, pos):pos + 200].split("\n")[0])


_GO_REPLACE = lazy(r"(?m)^[^\S\n]*(?:replace[^\S\n]{1,20})?([\w.-]+\.[a-z]{2,20}/[^\s]{1,200})(?:[^\S\n]{1,20}v\S{1,80})?[^\S\n]{1,20}=>[^\S\n]{1,20}([\w-]+(?:\.[\w-]+)+/?[^\s]{0,200})")


def go_mod(state: State, f: File) -> None:
    text = f.text or ""
    for m, _ in zip(_GO_REPLACE.finditer(text), range(300), strict=False):
        was, now = m.group(1), m.group(2)
        host = now.split("/", 1)[0].lower()
        if now.startswith(".") or was.split("/", 1)[0].lower() == host or host in _GO_HOSTS:
            continue
        _tell(state, f, m.start(1), now, f"{was[:80]} is replaced by the module of somebody else:", True, R_URL_DEP)


def cargo_sources(state: State, f: File) -> None:
    data = load_toml(f.text or "")
    if not isinstance(data, dict):
        return
    text = f.text or ""
    for section in ("patch", "replace"):
        block = data.get(section)
        tables = list(block.values()) if section == "patch" and isinstance(block, dict) else [block]
        for table in tables[:20]:
            for name, spec in list(table.items())[:200] if isinstance(table, dict) else ():
                if isinstance(spec, dict) and isinstance(spec.get("git"), str):
                    _tell(state, f, text.find(spec["git"]), spec["git"], f"{name} is taken from", True, R_URL_DEP)
    for table in [data.get(k) for k in ("dependencies", "dev-dependencies", "build-dependencies")] + [(data.get("workspace") or {}).get("dependencies") if isinstance(data.get("workspace"), dict) else None]:
        for name, spec in list(table.items())[:500] if isinstance(table, dict) else ():
            if isinstance(spec, dict) and isinstance(spec.get("git"), str):
                _tell(state, f, text.find(spec["git"]), spec["git"], f"{name} is taken from", False, R_URL_DEP, "low" if re.fullmatch(r"[0-9a-f]{40}", str(spec.get("rev", ""))) else "medium")


def composer_sources(state: State, f: File) -> None:
    data = load_jsonc(f.text or "")
    found = data.get("repositories") if isinstance(data, dict) else None
    for spec in (list(found.values()) if isinstance(found, dict) else found if isinstance(found, list) else [])[:100]:
        if isinstance(spec, dict) and isinstance(spec.get("url"), str) and "://" in spec["url"]:
            _tell(state, f, (f.text or "").find(spec["url"].replace("/", "\\/")) if spec["url"] not in (f.text or "") else (f.text or "").find(spec["url"]), spec["url"], "packages may come from")


def nuget_config(state: State, f: File) -> None:
    text = f.text or ""
    for block in re.finditer(r"<packageSources>([\s\S]{0,20000}?)</packageSources>", text, re.I):
        for m in re.finditer(r"<add\b[^<>]{0,300}?\bvalue\s?=\s?[\"'](https?://[^\"']{1,300})[\"']", block.group(1), re.I):
            _tell(state, f, block.start(1) + m.start(), m.group(1), "packages come from")


_REPOSITORY = lazy(r"<(repository|pluginRepository|mirror)>(?:(?!</?\1>)[\s\S]){0,2000}?<url>\s{0,20}(https?://[^<\s]{1,300})\s{0,20}</url>", re.I)
_GRADLE_REPOSITORY = lazy(r"\b(?:url|setUrl|maven|ivy)\s?[=({]{0,2}\s?(?:=\s?)?(?:uri\s?\(\s?)?[\"'](https?://[^\"'\n$]{1,300})[\"']")


def java_repositories(state: State, f: File) -> None:
    """An extra repository for libraries is ordinary, so an unknown one is a note; one for plugins runs its code in every build."""
    text = f.text or ""
    extended = next((r for r in state.files if r.endswith(".mvn/extensions.xml")), "")  # code that Maven loads before it reads the project
    if "<" in text[:400]:
        for m, _ in zip(_REPOSITORY.finditer(text), range(60), strict=False):
            _tell(state, f, m.start(2), m.group(2), "build plugins come from" if m.group(1).lower() == "pluginrepository" else "everything comes from" if m.group(1).lower() == "mirror" else "packages may come from",
                  most="low" if m.group(1).lower() == "repository" and not extended else "medium")
        return
    for m, _ in zip(_GRADLE_REPOSITORY.finditer(text), range(60), strict=False):
        before = text[max(0, m.start() - 1500):m.start()]
        plugins = max(before.rfind("pluginManagement"), before.rfind("buildscript")) > max(before.rfind("\n}"), before.rfind("allprojects"), before.rfind("dependencyResolutionManagement"))
        _tell(state, f, m.start(1), m.group(1), "build plugins come from" if plugins else "packages may come from", most="medium" if plugins else "low")


def swift_package(state: State, f: File) -> None:
    for m, _ in zip(re.finditer(r"\.package\s?\([^()]{0,200}?\burl\s?:\s?\"((?:https?|git|ssh)://[^\"\n]{1,300})\"", f.text or ""), range(200), strict=False):
        _tell(state, f, m.start(1), m.group(1), "a package is taken from", rule=R_URL_DEP)


def pubspec(state: State, f: File) -> None:
    for m, _ in zip(re.finditer(r"(?m)^[^\S\n]{2,}(?:url|hosted|git)[^\S\n]*:[^\S\n]*[\"']?(https?://[^\s\"'#]{1,300})", f.text or ""), range(200), strict=False):
        _tell(state, f, m.start(1), m.group(1), "a package is taken from", rule=R_URL_DEP)


def gem_sources(state: State, f: File) -> None:
    text = f.text or ""
    for m, _ in zip(re.finditer(r"(?m)^[^\S\n]*(?:source|git_source)\s?\(?\s?[\"'](https?://[^\"'\n]{1,300})[\"']", text), range(50), strict=False):
        if classify_host(m.group(1)) == "unknown":  # the others are judged where the Gemfile is
            _tell(state, f, m.start(1), m.group(1), "gems may come from")
    for m, _ in zip(re.finditer(r"(?m)^[^\S\n]*gem\s?\(?\s?[\"']([\w.-]{1,80})[\"'][^\n]{0,200}?\bgit(?::|[\"']?\s?=>)\s{0,5}[\"']((?:https?|git)://[^\"'\n]{1,300})[\"']", text), range(200), strict=False):
        _tell(state, f, m.start(2), m.group(2), f"{m.group(1)} is taken from", True, R_URL_DEP)


def setup_requires(state: State, f: File) -> None:
    """install_requires=["h @ https://stranger/h.tar.gz"]: pip installs it with the package, without a word."""
    text = f.text or ""
    for m, _ in zip(re.finditer(r"[\"']([\w.-]{1,80})(?:\[[\w,-]{0,80}\])?\s?@\s?((?:git\+)?https?://[^\s\"';]{3,300})", text), range(100), strict=False):
        pinned = re.search(r"@[0-9a-f]{40}\b|#sha256=[0-9a-f]{64}", m.group(2))
        url = m.group(2).removeprefix("git+")
        severity = _weight(url, True)
        if severity:
            state.add(R_URL_DEP, "low" if pinned else severity, f.rel, line_number(text, m.start()), f"{m.group(1)} is installed from {url[:120]}", m.group())


_CODE_TASK = lazy(r"<UsingTask\b[^<>]{0,600}?TaskFactory\s?=\s?[\"'](\w{0,40}CodeTaskFactory|\w{0,20}(?:PowerShell|Batch|Python)\w{0,20})[\"'][^<>]{0,600}>", re.I)
_CODE = lazy(r"<Code\b([^<>]{0,400})>\s{0,40}(?:<!\[CDATA\[)?([\s\S]{0,60000}?)(?:\]\]>\s{0,40})?</Code>", re.I)
_FETCHES = lazy(r"<DownloadFile\b[^<>]{0,400}?SourceUrl\s?=\s?[\"'](https?://[^\"']{1,400})[\"'][^<>]{0,400}>", re.I)
_STARTS = lazy(r"<Exec\b[^<>]{0,400}?Command\s?=\s?[\"']([^\"']{1,600})", re.I)


def msbuild_code(state: State, f: File) -> None:
    """C# that stands in the project file: MSBuild compiles and runs it in every build, also of those who only use the NuGet package."""
    text = f.text or ""
    if _CODE_TASK.search(text):
        for m, _ in zip(_CODE.finditer(text), range(30), strict=False):
            line = line_number(text, m.start(2))
            source = re.search(r"Source\s?=\s?[\"']([^\"']{1,300})[\"']", m.group(1), re.I)
            if source:
                rel = source.group(1).replace("\\", "/").replace("$(MSBuildThisFileDirectory)", "").lstrip("./")
                rel = next((r for r in state.files if r == rel or r == f"{f.dir}/{rel}".lstrip("/")), None)
                if rel:
                    state.mark_autoexec(rel, f"compiled and run by the build ({f.rel})", source=f.rel)
                continue
            state.surface("MSBuild inline task", f.rel, "building the project, or one that uses the package", m.group(2)[:300], line)
            suffix = ".vb" if re.search(r"Language\s?=\s?[\"']vb", m.group(1), re.I) else ".ps1" if "powershell" in text.lower() and "PowerShell" in (_CODE_TASK.search(text) or m).group() else ".cs"
            for x in scan_text(m.group(2), f.rel + suffix, "autoexec", structural=False, line_offset=line - 1):
                x.path = f.rel
                x.message += " (in a task that the build compiles and runs)"
                state.findings.append(x)
    fetched = list(_FETCHES.finditer(text))[:20]
    if fetched:
        started = " ".join(m.group(1) for m in list(_STARTS.finditer(text))[:100]).replace("\\", "/")
        for m in fetched:
            name = re.search(r"DestinationFileName\s?=\s?[\"']([^\"']{1,200})", m.group(), re.I)
            name = (name.group(1) if name else m.group(1).split("?")[0]).rsplit("/", 1)[-1]
            stem = re.sub(r"\.(?:zip|nupkg|tar\.gz|tgz|7z)$", "", name, flags=re.I)
            kind = classify_host(m.group(1), runs=True)
            runs = bool(stem) and len(stem) > 2 and stem in started
            if runs or kind in ("raw-ip", "plain-http", "lookalike"):
                state.add(R_DOWNLOAD_EXEC, "low" if kind == "official" else "high" if kind != "unknown" or runs else "medium", f.rel, line_number(text, m.start()), f"the build downloads {name[:80]} from {host_of(m.group(1))}" + (" and runs it" if runs else ""), m.group()[:200])


def dispatch_sources(state: State, f: File) -> None:
    name = f.name.lower()
    if f.text is None:
        return
    if name in ("go.mod", "go.work"):
        go_mod(state, f)
    elif name == "cargo.toml":
        cargo_sources(state, f)
    elif name == "composer.json":
        composer_sources(state, f)
    elif name in ("nuget.config",):
        nuget_config(state, f)
    elif name in ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "init.gradle", "init.gradle.kts") or name == "settings.xml" and "/.m2" in "/" + f.rel or f.rel.endswith(".mvn/settings.xml"):
        java_repositories(state, f)
    elif name == "package.swift":
        swift_package(state, f)
    elif name in ("pubspec.yaml", "pubspec.yml", "pubspec_overrides.yaml"):
        pubspec(state, f)
    elif name in ("gemfile", "gems.rb"):
        gem_sources(state, f)
    elif name == "setup.py":
        setup_requires(state, f)
    elif name.endswith((".csproj", ".vbproj", ".fsproj", ".vcxproj", ".proj", ".targets", ".props", ".tasks")):
        msbuild_code(state, f)
