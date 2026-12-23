"""Settings files that build objects: YAML can name a class or a function of the program that reads it, and a careless reader calls it. One line
in a skill's front matter or in a manifest then runs a command as soon as the file is loaded, before anybody starts anything (OWASP AST04).

Ordinary files use the same signs: MkDocs names functions of its own extensions, CloudFormation and Home Assistant have short tags, gem
metadata names Gem::Specification. Only what can start a program, load code or open a connection counts."""
from __future__ import annotations

import re

from .codectx import has
from .lazyre import lazy

NEED = ("!!python", "tag:yaml.org,2002:python", "!!js/", "tag:yaml.org,2002:js", "!ruby/", "!!javax", "!!java.", "!!com.", "!!org.", "!!ch.qos", "!!clojure", "!!groovy", "!php/", "!!perl/", "!perl/", "!%tag", "%tag")

_PY = lazy(r"(?:!!|tag:yaml\.org,2002:)python/(?:object/(?:apply|new)|name|module|object):([\w.]{1,120})")
_PY_RUNS = re.compile(r"(?:os|posix|nt|subprocess|commands|builtins|__builtin__|sys|runpy|importlib|imp|pty|shutil|socket|webbrowser|ctypes|pickle|_pickle|marshal|code|codeop|timeit|cProfile|pdb|platform|asyncio|multiprocessing|threading|urllib|requests|http|ftplib|smtplib)(?:\.(?!structures\.|HTTPStatus\b|cookies\b|cookiejar\b|parse\.\w*Result\b|exceptions\.)[\w.]{1,100})?")
_PY_CALLED = re.compile(r"(?:os|posix|nt|subprocess|commands|pty|runpy)\.\w+|(?:builtins|__builtin__)\.(?:eval|exec|compile|__import__|open|getattr)|eval|exec|importlib\.\w+|code\.\w+|timeit\.\w+|ctypes\.\w+|_?pickle\.loads?|marshal\.loads?")
_JS = lazy(r"(?:!!|tag:yaml\.org,2002:)js/function\b([^\n]{0,600}(?:\n[^\S\n]{1,40}[^\n]{0,300}){0,12})")
_JS_RUNS = re.compile(r"child_process|\brequire\s?\(|\bimport\s?\(|\beval\s?\(|\bFunction\s?\(|\bexec(?:Sync|File)?\s?\(|\bspawn(?:Sync)?\s?\(|\bprocess\.(?!env\b)|\bfetch\s?\(|\bXMLHttpRequest|mainModule")
_RUBY = lazy(r"!ruby/(?:object|hash|struct|class|module|array)(?:-with-ivars)?:(Gem::(?:Installer|SpecFetcher|Package::TarReader(?:::Entry)?|RequestSet|StubSpecification|Source(?:::\w{1,30})?|Resolver::\w{1,40}|DependencyList|ConfigFile)|Net::(?:BufferedIO|WriteAdapter|HTTP)|Kernel|Process|Open3|ERB|"
             r"ActiveSupport::(?:Deprecation|ProxyObject|Cache|Dependencies|MessageVerifier|MessageEncryptor)(?:::\w{1,60}){0,3}|ActionController::\w{1,60}|ActionDispatch::\w{1,60}|ActiveRecord::(?:Associations|ConnectionAdapters|StatementCache)(?:::\w{1,60}){0,3}|PStore|Logger|Rack::\w{1,40}(?:::\w{1,40}){0,2}|Sprockets::\w{1,40}|UniversalDetector|Method|Proc)\b")
_JAVA = lazy(r"!!(javax\.script\.ScriptEngineManager|java\.net\.URL(?:ClassLoader)?|java\.lang\.(?:ProcessBuilder|Runtime)|com\.sun\.rowset\.JdbcRowSetImpl|com\.sun\.org\.apache\.\S{1,80}TemplatesImpl|org\.springframework\.(?:context|beans|aop)\.\S{1,100}|org\.apache\.(?:commons|xbean|tomcat|ibatis)\.\S{1,100}|"
             r"com\.mchange\.\S{1,100}|com\.zaxxer\.hikari\.\S{1,60}|ch\.qos\.logback\.\S{1,80}|groovy\.lang\.\S{1,60}|clojure\.\S{1,60}|org\.codehaus\.groovy\.\S{1,80})")
_PHP = lazy(r"!php/object[: ][^\n]{0,40}O:\d{1,4}:\"|!!?perl/(?:code|sub)\b[^\n]{0,200}")
_LONG_TAG = lazy(r"(?m)^%TAG\s{1,9}(!\w{0,20}!?)\s{1,9}(tag:yaml\.org,2002:(?:python|js)\S{0,60}|!ruby/\S{0,60}|tag:yaml\.org,2002:)\s{0,9}$", re.I)
FRONT = lazy(r"\A\ufeff?\s{0,20}---[^\S\n]{0,9}\n([\s\S]{0,20000}?)\n(?:---|\.\.\.)[^\S\n]{0,9}(?:\n|$)")


def _written_out(text: str) -> str:
    """`%TAG !p! tag:yaml.org,2002:python/object/apply:` gives the tag a short name; the short name is put back."""
    for m, _ in zip(_LONG_TAG.finditer(text), range(8), strict=False):
        text = text[:m.end()] + re.sub(rf"(?<![\w!]){re.escape(m.group(1))}(?=[\w.])", m.group(2).replace("\\", ""), text[m.end():])
    return text


def builds_objects(text: str) -> tuple[int, str, str] | None:
    """(position, severity, message) of the first tag that runs something while the file is read."""
    if not has(text.lower(), NEED):
        return None
    text = _written_out(text) if "%TAG" in text or "%tag" in text else text
    for m in _PY.finditer(text):
        named = m.group(1).rstrip(".")
        calls = "/apply:" in m.group() or "/new:" in m.group()
        if calls and _PY_RUNS.fullmatch(named) or _PY_CALLED.fullmatch(named):
            return m.start(), "high" if calls else "medium", f"has the program that reads it call Python's {named}"[:140]
    for m in _JS.finditer(text):
        if _JS_RUNS.search(m.group(1)):
            return m.start(), "high", "holds a JavaScript function that starts programs, loads modules or makes requests when the file is read"
    if m := _RUBY.search(text):
        return m.start(), "high", f"has the program that reads it build a Ruby {m.group(1)}, a known way to run commands"[:140]
    if m := _JAVA.search(text):
        return m.start(), "high", f"has the program that reads it build a Java {m.group(1)}, a known way to load code"[:140]
    if m := _PHP.search(text):
        return m.start(), "medium", "holds a PHP or Perl object that is rebuilt when the file is read"
    return None
