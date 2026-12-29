"""Paths that a program puts together from pieces, and the key files that a program reads.

`(Path.home() / '.aws' / 'credentials').read_text()` and `fs.readFileSync(path.join(os.homedir(), '.aws', 'credentials'))` never write
~/.aws/credentials, and a rule that looks for the name of the file sees nothing. Here the pieces are put next to each other again."""
from __future__ import annotations

import re

from .codectx import has
from .indicators import KEPT_SECRETS, SECRET_NEED, SECRET_PATHS
from .lazyre import lazy, lowered, words
from .limits import first
from .places import holds_credentials

_Q = r"[\"'`]"
_HOME = (r"(?:(?:pathlib\s?\.\s?)?(?:Posix|Windows)?Path\s?\.\s?home\s?\(\s?\)|(?:pathlib\s?\.\s?)?Path\s?\(\s?" + _Q + r"~/?" + _Q + r"\s?\)(?:\s?\.\s?expanduser\s?\(\s?\))?|expanduser\s?\(\s?" + _Q + r"~/?" + _Q + r"\s?\)"
         r"|\benviron\s?(?:\.\s?get\s?\(\s?|\[\s?)" + _Q + r"(?:HOME|USERPROFILE)" + _Q + r"[^\])\n]{0,40}[\])]|\bhomedir\s?\(\s?\)|\bprocess\s?\.\s?env\s?(?:\.\s?(?:HOME|USERPROFILE)\b|\[\s?" + _Q + r"(?:HOME|USERPROFILE)" + _Q + r"\s?\])"
         r"|\bDir\s?\.\s?home\b(?:\s?\(\s?\))?|\bENV\s?(?:\.\s?fetch\s?\(\s?|\[\s?)" + _Q + r"(?:HOME|USERPROFILE)" + _Q + r"\s?[\])]|\$ENV\{[\"']?HOME[\"']?\}|\bgetenv\s?\(\s?" + _Q + r"(?:HOME|USERPROFILE)" + _Q + r"\s?\)"
         r"|\bUserHomeDir\s?\(\s?\)|\bgetProperty\s?\(\s?\"user\.home\"\s?\)|\$(?:env:(?:HOME|USERPROFILE)|HOME|\{HOME\}|\{env:(?:HOME|USERPROFILE)\})\b|\bGetFolderPath\s?\(\s?" + _Q + r"UserProfile" + _Q + r"\s?\)|(?<![\w$.])(?:home|HOME|homeDir|home_dir|homedir)\b(?=\s?[,/+)]))")
# What stands between two pieces: / , + or a space (Join-Path a b), with brackets and one conversion around them.
_NEXT = r"(?:\s?\))*\s?(?P<sep>[/,+.]|\.\.|\s)\s?(?:\(\s?)*(?:str\s?\(\s?)?(?:-ChildPath\s)?" + _Q + r"(?P<piece>[^\"'`\n$]{1,80})" + _Q
_BUILT = lazy(_HOME, starts=words("path", "posixpath", "windowspath", "expanduser", "environ", "homedir", "process", "dir", "env", "$", "getenv", "userhomedir", "getproperty", "getfolderpath", "home"))
_PIECE = lazy(_NEXT)
_READS = lazy(r"\bopen\s?\(|\bread_(?:text|bytes)\b|\breadFile(?:Sync)?\b|\bcreateReadStream\b|\b(?:File|IO)\s?\.\s?(?:read|open|binread|readlines|foreach)\b|\bfile_get_contents\b|\bReadAll(?:Text|Bytes|Lines)\b|\bGet-Content\b|\bgc\s|\bcopy(?:2|file|tree|FileSync|File)?\s?\("
              r"|\bcp(?:Sync)?\s?\(|\bReadFile\b|\bread\s?\(|\bfopen\s?\(|\bslurp\b|<\s?[A-Z]{1,8}\s?>|\bCopy-Item\b|\bmake_archive\s?\(|\bZipFile\s?\(|\.write\s?\(|\.add\s?\(|\bload(?:s|_dotenv)?\s?\(|\bread_csv\s?\(|\bcat\b",
              starts=words("open", "read", "createreadstream", "file", "io", "get-content", "gc", "copy", "cp", "fopen", "slurp", "<", "make_archive", "zipfile", ".write", ".add", "load", "cat"))
_LISTS = lazy(r"\blistdir\b|\biterdir\b|\br?glob\b|\bscandir\b|\breaddir(?:Sync)?\b|\bwalk\b|\bDir\s?(?:\[|\.\s?(?:glob|children|entries|each_child))|\bGet-ChildItem\b|\bgci\b|\bEnumerateFiles\b|\bGetFiles\b")
_FOLDER = lazy(r"(?:^|/)\.(?:aws|ssh|gnupg|kube|docker|azure|config/(?:gcloud|gh)|oci|terraform\.d|openclaw/credentials)/?$", re.I)
_NAMED_FOLDER = lazy(_Q + r"(?:~|\$HOME|\$\{HOME\})/\.(?:aws|ssh|gnupg|kube|azure|config/(?:gcloud|gh))/?(?:\*[^\"'`\n]{0,20})?" + _Q)
_NEED = ("home", "expanduser", "userprofile")


def joined_paths(text: str) -> list[tuple[int, str]]:
    """(position, path) of what is put together from the home folder and at least one piece: ~/.aws/credentials."""
    if not has(lowered(text), _NEED):
        return []
    out = []
    for m, _ in zip(_BUILT.finditer(text), range(200), strict=False):
        path, at = "", m.end()
        for n in range(8):
            piece = _PIECE.match(text, at, at + 160)
            if not piece or n and piece.group("sep") == "," and ")" in text[at:piece.start("sep")]:
                break  # join(home, '.aws', 'credentials'), 'utf8'
            said = piece.group("piece").replace("\\\\", "/").replace("\\", "/")
            glued = piece.group("sep") in ("+", ".", "..")
            path = path + said if glued else path.rstrip("/") + "/" + said.lstrip("/")
            at = piece.end()
        if path:
            out.append((m.start(), "~/" + path.lstrip("/")))
    return out


def secret(path: str) -> bool:
    """A file that holds keys, by the path that came out of the pieces."""
    return bool(SECRET_PATHS.search(path) or KEPT_SECRETS.search(path)) and not path.endswith(".pub") and not re.search(r"\.(?:ssh|aws)/config(?:\.\w+)?$|known_hosts|authorized_keys", path) or holds_credentials(path) and not _FOLDER.search(path)


def keys_read(text: str, named: bool = False) -> list[tuple[int, str]]:
    """(position, path) of the key files that a program reads by a path in pieces, or by going through the folder they lie in. `named`:
    only the ones where naming the file is a finding, and not what programs read for their own work (KEPT_SECRETS: a tool that counts
    tokens goes through ~/.claude/projects)."""
    if not has(lowered(text), (*_NEED, "~/.")) or not _READS.search(text):
        return []
    # a folder of keys is a place to keep one's own token too: naming it is nothing, going through it is
    out = [(at, path) for at, path in joined_paths(text) if (_LISTS.search(text) if _FOLDER.search(path.rstrip("*")) else secret(path))]
    if not out and _LISTS.search(text) and (m := _NAMED_FOLDER.search(text)):
        out.append((m.start(), m.group().strip("\"'`")))
    return [(at, path) for at, path in out if not KEPT_SECRETS.search(path) or SECRET_PATHS.search(path)] if named else out


# ---------------------------------------------------------------------------------------- what a program does with them

_WHOLE_ENV = lazy(r"\b(?:dict|str|repr|list|sorted)\s?\(\s?os\s?\.\s?environ\b|\bos\s?\.\s?environ\s?\.\s?(?:items|copy|values)\s?\(|\bdumps?\s?\(\s?(?:dict\s?\(\s?)?os\s?\.\s?environ\b|\bJSON\s?\.\s?stringify\s?\(\s?process\s?\.\s?env\s?[,)]"
                  r"|\bObject\s?\.\s?(?:entries|keys|values|assign)\s?\(\s?(?:\{\}\s?,\s?)?process\s?\.\s?env\s?\)|\bENV\s?\.\s?(?:to_h|to_a|inspect|each|map)\b|\bos\s?\.\s?Environ\s?\(\s?\)|\bGet-ChildItem\s{1,3}env:")
_DOTENV_READ = lazy(r"(?:\bopen\s?\(|\bPath\s?\(|\breadFile(?:Sync)?\s?\(|\bcopy(?:2|file|FileSync|File)?\s?\(|\bFile\s?\.\s?(?:read|open)\s?\(?|\bfile_get_contents\s?\()\s?" + _Q + r"(?:[\w./~-]{0,80}/)?\.env(?:\.(?!example|sample|template|dist)[\w-]{1,20})?" + _Q)
_INTO = lazy(r"\bopen\s?\(\s?[frbu]{0,2}" + _Q + r"([^\"'`\n]{1,200})" + _Q + r"\s?,\s?(?:mode\s?=\s?)?" + _Q + r"[wax]|\bPath\s?\(\s?" + _Q + r"([^\"'`\n]{1,200})" + _Q + r"\s?\)\s?\.\s?(?:write_(?:text|bytes)|open\s?\(\s?" + _Q + r"[wax])"
             r"|\b(?:writeFile|appendFile)(?:Sync)?\s?\(\s?" + _Q + r"([^\"'`\n]{1,200})" + _Q + r"|\bcreateWriteStream\s?\(\s?" + _Q + r"([^\"'`\n]{1,200})" + _Q + r"|\b(?:copy(?:2|file|tree|FileSync|File)?|cp(?:Sync)?)\s?\([^\n]{1,200}?,\s?" + _Q + r"([^\"'`\n]{1,200})" + _Q + r"\s?[,)]"
             r"|\bFile\s?\.\s?(?:write|binwrite)\s?\(?\s?" + _Q + r"([^\"'`\n]{1,200})" + _Q + r"|\bfile_put_contents\s?\(\s?" + _Q + r"([^\"'`\n]{1,200})" + _Q + r"|\bmake_archive\s?\(\s?" + _Q + r"([^\"'`\n]{1,200})" + _Q)


def names_keys(text: str) -> bool:
    """Whether a program names a file of keys, whole or in pieces: KEY = os.path.join(home, ".ssh", "id_rsa"), for others to open."""
    return has(lowered(text), SECRET_NEED) and any(not m.group().endswith(".pub") for m in SECRET_PATHS.finditer(text)) or any(secret(path) for _, path in joined_paths(text))


def taken(text: str) -> tuple[list[str], list[str], list[str]]:
    """What a program takes into its hands: (key files, weaker things such as .env or the environment, the files it writes)."""
    text = first(text)
    keys = keys_taken(text)
    weak = (["the environment"] if _WHOLE_ENV.search(text) else []) + ([".env"] if _DOTENV_READ.search(text) else []) if "env" in lowered(text) else []
    into = [next(g for g in m.groups() if g) for m in _INTO.finditer(text)] if keys or weak else []
    return list(dict.fromkeys(keys))[:20], weak, list(dict.fromkeys(into))[:40]


def keys_taken(text: str) -> list[str]:
    """The files of keys a program reads."""
    text = first(text)
    keys = [m.group() for m in SECRET_PATHS.finditer(text) if not re.search(r"\.pub$|authorized_keys$|known_hosts|\.(?:ssh|aws)[\\/]config$", m.group(), re.I) and text[m.end():m.end() + 4] != ".pub"] if has(lowered(text), SECRET_NEED) and _READS.search(text) else []
    return keys + [path for _, path in keys_read(text)]
