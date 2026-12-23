"""Code that runs because its package is loaded, though nobody calls it: Go's init(), a C constructor, Rust's #[ctor], a static block in
Java, a module initializer in C#. A library that reaches the network and starts a program there does it in every program that imports it.
"""
from __future__ import annotations

import posixpath
import re

from .content_rules import R_DECODE_EXEC, R_DOWNLOAD_EXEC, R_EXFIL, R_PERSIST, R_REVERSE_SHELL
from .lazyre import lazy
from .mates import close, place, together
from .model import rank
from .text import line_number

_FIRST = {
    ".go": (lazy(r"(?m)^func\s+init\s*\(\s*\)\s*\{"), "init()"),
    ".rs": (lazy(r"#\[(?:ctor(?:::ctor)?|used|link_section\s*=\s*\"\.init_array[^\"]*\")[^\]\n]{0,80}\]\s*(?:pub\s+)?(?:unsafe\s+)?(?:extern\s+\"C\"\s+)?fn\s+\w+\s*\([^)\n]*\)\s*\{"), "a constructor"),
    ".c": (lazy(r"__attribute__\s*\(\(\s*(?:__)?constructor(?:__)?[^)\n]{0,20}\)\)[^;{]{0,200}\{"), "a constructor"),
    ".java": (lazy(r"(?m)(?:^|[{};])[^\S\n]*static\s*\{"), "a static block"),
    ".cs": (lazy(r"\[\s*(?:[\w.]+\.)?ModuleInitializer\s*\][^{;]{0,200}\{"), "a module initializer"),
}
_KINDS = {".go": ".go", ".rs": ".rs", ".c": ".c", ".cc": ".c", ".cpp": ".c", ".cxx": ".c", ".h": ".c", ".hpp": ".c", ".m": ".c", ".java": ".java", ".cs": ".cs"}
_REACHES = lazy(r"https?://|\bhttp\.|\bgetenv\b|\bnet\.Dial|\bSocket\b|\bconnect\s*\(|base64|\bexec\b|\bCommand\b|\bsystem\s*\(|\bpopen\s*\(|\bProcess\b|ProcessBuilder|\.ssh\b|\.aws\b|\bEnviron\b", re.I)
_STRONG = {R_DOWNLOAD_EXEC, R_DECODE_EXEC, R_EXFIL, R_REVERSE_SHELL, R_PERSIST}


def first_run(state, f) -> None:
    kind = _KINDS.get(posixpath.splitext(f.rel.lower())[1])
    if not kind or f.text is None or f.rel in state.autoexec or state.inert(f.rel):
        return
    from .patterns import scan_text
    from .policy import is_test_code

    if is_test_code(f.rel):
        return
    pattern, name = _FIRST[kind]
    if not re.search(r"\binit\b|ctor|init_array|constructor|static\s*\{|ModuleInitializer", f.text):
        return
    for m, _ in zip(pattern.finditer(f.text), range(20), strict=False):
        body = f.text[m.end():close(f.text, m.end())]
        text, places = together(state.files, f.rel, body, m.end())
        if not _REACHES.search(text):
            continue
        above = line_number(f.text, m.end()) - 1
        for found in scan_text(text, f.rel, "autoexec", structural=False):
            if found.rule in _STRONG and rank(found.severity) >= rank("high"):
                there = place(places, found.line)
                if there:
                    found.path, found.line = there
                    found.message += f" (started by {name} in {f.rel.rsplit('/', 1)[-1]}, which runs as soon as the package is loaded)"
                else:
                    found.line += above
                    found.message += f" (in {name}, which runs as soon as the package is loaded)"
                state.findings.append(found)
