"""How a file is read when its name ends in something less common than .py, .js or .sh: a .wsgi file is Python, a .ksh file is a shell
script, the <script> of a .vue file is JavaScript. The rules that follow values need to know the language; without this table the same
theft that is stopped in app.js would pass in App.vue.
"""
from __future__ import annotations

import posixpath
import re

from .goeson import git_hook
from .lazyre import lazy

_KINDS = {
    ".py": ".pyi .pyx .pxd .pxi .py2 .py3 .wsgi .sage .star .bzl .bazel .rpy .pyt .xsh .tac .pyde .mojo .ipy .gypi",
    ".js": ".es6 .es .jsm .sjs .gs .ssjs .jscad .jsx.flow .es5 .userscript .pac",
    ".sh": ".command .ksh .csh .tcsh .bats .ash .dash .mksh .tool .ebuild .eclass .slackbuild .pkgbuild .postinst .preinst .postrm .prerm",
    ".rb": ".ru .thor .jbuilder .cap .builder .rbw .rabl .arb",
    ".php": ".php3 .php4 .php5 .php7 .php8 .phps .pht .module .theme .engine .ctp",
    ".pl": ".plx .pl6 .al .psgi",
    ".ps1": ".pssc .psrc",
    ".cs": ".csx",
    ".java": ".bsh",
    ".c": ".cxx .hxx .hh .mm .ino .cu .cppm .ixx",
}
_READ = {ext: kind for kind, exts in _KINDS.items() for ext in exts.split()}
# Programs in languages that nothing here follows value by value. Their lines and the commands they start are read all the same.
OTHER_CODE = frozenset(".awk .gawk .tcl .itcl .expect .exp .lua .luau .moon .hx .vim .el .lisp .lsp .cl .scm .rkt .fs .fsx .fsi .nix .coffee .litcoffee .iced .cr .sbt .sc .vb .vba .bas .cls .frm .pas "
                       ".dpr .lpr .au3 .ahk .ahk2 .iss .nsi .nsh .sol .cljs .cljc .edn .bb .fnl .janet .raku .rakumod .p6 .d .di .ada .adb .cob .cbl .f90 .f95 .for .odin .gleam .elm .purs .re .res .rei .vala "
                       ".wren .gd .tres .tscn .postcss .just .mak .jenkinsfile .bicep .rego .cue .dhall .jsonnet .libsonnet .kql .plsql .pls .psql .vsl .osascript .jxa .robot .ps1xml .csh .install "
                       ".vue .svelte .astro .marko .riot .ejs .erb .rhtml .jsp .jspx .asp .aspx .ascx .ashx .cshtml .razor .gsp .cfm .cfc .inc".split())
_PHP = lazy(r"<\?(?:php\b|=)")
_SCRIPT = lazy(r"<script\b([^>]{0,1000})>([\s\S]*?)(?:</script\s{0,20}>|\Z)", re.I)
_NO_SCRIPT = lazy(r"\btype\s*=\s*[\"']?(?!(?:text|application)/(?:java|ecma|type|x-java)script|module|ts\b)[\w./+-]+|\bsrc\s*=", re.I)
_FENCE = lazy(r"\A\s{0,200}---[^\S\n]{0,20}\n([\s\S]*?)\n---")
_TAG = lazy(r"<%(?![%#])[=\-!@$]{0,2}([\s\S]*?)[-=]?%>")
_HOST = lazy(r"\brequire\s{0,9}\(|\bprocess\.|\bipcRenderer\b|\bnw\.|\bchild_process\b|\bfrom\s{0,9}[\"'](?:node:)?(?:fs|os|child_process)\b|\bActiveXObject\b|\bchrome\.\w|\bbrowser\.\w|__TAURI__|\bNeutralino\.")
_TAGGED = {".ejs": ".js", ".erb": ".rb", ".rhtml": ".rb", ".jsp": ".java", ".jspx": ".java", ".gsp": ".groovy", ".aspx": ".cs", ".ascx": ".cs", ".ashx": ".cs", ".asp": ".vbs"}


def ending(rel: str) -> str:
    return posixpath.splitext(posixpath.basename(rel.lower()))[1]


def read_as(rel: str, text: str) -> str:
    """The extension of the language to read a file as, or "" for what its own name says."""
    ext = ending(rel)
    if ext in (".inc", ".install", ".tpl", ".html", ".htm", "") and _PHP.search(text, 0, 5000):
        return ".php"
    if ext == ".install" or not ext and git_hook(rel) and not text.startswith("#!"):  # git gives a hook without a #! line to sh
        return ".sh"
    return _READ.get(ext, "")


def is_other_code(rel: str) -> bool:
    ext = ending(rel)
    return ext in _READ or ext in OTHER_CODE


_REQUIRE_BY = lazy(r"\b(?:const|let|var)\s{1,9}([\w$]{1,60})\s{0,9}=\s{0,9}(?:(?:globalThis|global|module|process\.mainModule|module\.constructor(?:\.prototype)?|Module\.prototype)\s?\.\s?)?(?:require(?:\s?\.\s?bind\s?\([^()\n]{0,40}\))?(?=\s{0,9}[;,\n])|createRequire\s?\()"
                   r"|\b(?:const|let|var)\s{1,9}([\w$]{1,60})\s{0,9}=\s{0,9}\(\s?(\w{1,20})\s?\)\s?=>\s?require\s?\(\s?\3\s?\)")


def with_require(text: str) -> str:
    """JavaScript that loads its modules through another name (const load = require), as if it said require. No line moves."""
    if "equire" not in text:
        return text
    names = {m.group(1) or m.group(2) for m, _ in zip(_REQUIRE_BY.finditer(text), range(20), strict=False)} - {"require"}
    if not names:
        return text
    return re.sub(rf"(?<![\w$.])(?:{'|'.join(map(re.escape, sorted(names)))})(?=\s?\(\s?['\"`])", "require", text)


def _only(text: str, spans: list[tuple[int, int]]) -> str:
    """The text with everything outside the spans made blank; lines stay where they were."""
    out, last = [], 0
    for a, b in spans:
        out += ["\n" * text.count("\n", last, a), " ;" if last else "", text[a:b]]
        last = b
    return "".join(out)


def scripts_in(rel: str, text: str) -> tuple[str, str] | None:
    """(the program, its language) that a page or a template carries, or None."""
    ext = ending(rel)
    if ext in (".vue", ".svelte", ".astro", ".marko", ".riot", ".html", ".htm", ".xhtml", ".hta", ".cshtml", ".razor") and len(text) < 5_000_000:
        spans = [m.span(2) for m in _SCRIPT.finditer(text) if not _NO_SCRIPT.search(m.group(1))]
        fence = _FENCE.match(text) if ext == ".astro" else None
        if fence:
            spans.insert(0, fence.span(1))
        program = _only(text, spans) if spans else ""
        # In a browser a page has no files and no programs to start. A page of a desktop app or an extension does.
        return (program, ".js") if program.strip() and (ext not in (".html", ".htm", ".xhtml") or _HOST.search(program)) else None
    if ext in _TAGGED and len(text) < 5_000_000:
        spans = [m.span(1) for m in _TAG.finditer(text)]
        return (_only(text, spans), _TAGGED[ext]) if spans else None
    return None
