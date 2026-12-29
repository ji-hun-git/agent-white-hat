"""The Tab key: what can come next in a `pah` line.

What a shell loads is a dozen lines that ask `pah` itself when the key is pressed. So the answer always fits the version that is installed, explains
itself in the reader's language, and knows the sessions, shields and servers of this computer, whose names nobody types by hand.

The words travel in an environment variable, one behind the other with a sign between them that no key types, and never as a part of a command.
Names that come from files on this computer are given out only when they are made of plain letters: bash would run what stands in `$(...)`.
"""
from __future__ import annotations

import os
import re

from . import lang
from .lang import say

WORDS, BETWEEN = "PAH_WORDS", "\x1f"
FILES = "files"  # the line that says: here belongs a file or a folder, which the shell itself knows best
_PLAIN = re.compile(r"[\w@][\w.@-]{0,119}", re.A)
_MOST = 60

SCRIPTS = {
    "powershell": r'''
# Tab completion for pah (agent-white-hat)
Register-ArgumentCompleter -Native -CommandName pah -ScriptBlock {
    param($word, $line, $at)
    $said = @($line.CommandElements | Select-Object -Skip 1 | Where-Object { $_.Extent.EndOffset -lt $at } | ForEach-Object { "$_".Trim("'", '"') }) + "$word"
    $before = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
        $env:PAH_WORDS = $said -join [char]31
        $found = @(pah completion --words 2>$null)
    } finally {
        [Console]::OutputEncoding = $before
        Remove-Item Env:PAH_WORDS -ErrorAction SilentlyContinue
    }
    foreach ($one in $found) {
        $name, $what = $one -split "`t", 2
        if ($what) { [System.Management.Automation.CompletionResult]::new($name, $name, 'ParameterValue', $what) }
    }
}
''',
    "bash": r'''
# Tab completion for pah (agent-white-hat)
_pah() {
  local i line tab=$'\t' said="${COMP_WORDS[1]}"
  for ((i = 2; i <= COMP_CWORD; i++)); do said+=$'\x1f'"${COMP_WORDS[i]}"; done
  COMPREPLY=()
  while IFS= read -r line; do
    if [[ $line == *$tab* ]]; then COMPREPLY+=("${line%%$tab*}"); fi
  done < <(PAH_WORDS="$said" pah completion --words 2>/dev/null)
}
complete -o default -F _pah pah
''',
    "zsh": r'''
#compdef pah
# Tab completion for pah (agent-white-hat)
_pah() {
  local line files tab=$'\t' ret=1
  local -a found
  while IFS= read -r line; do
    if [[ $line == *$tab* ]]; then found+=("${${line%%$tab*}//:/\\:}:${line#*$tab}"); else files=1; fi
  done < <(PAH_WORDS="${(pj:\x1f:)words[2,CURRENT]}" pah completion --words 2>/dev/null)
  (( $#found )) && _describe pah found && ret=0
  [[ -n $files ]] && _files && ret=0
  return ret
}
if [[ $funcstack[1] == _pah ]]; then
  _pah
else
  (( $+functions[compdef] )) || { autoload -Uz compinit; compinit -i; }
  compdef _pah pah
fi
''',
    "fish": r'''
# Tab completion for pah (agent-white-hat)
function __pah_next
    set -l said (commandline -opc)
    set -e said[1]
    set -l now (commandline -ct)
    for line in (env PAH_WORDS=(string join \x1f -- $said "$now") pah completion --words 2>/dev/null)
        if test "$line" = files
            __fish_complete_path "$now"
        else
            printf '%s\n' $line
        end
    end
end
complete -c pah -f -a '(__pah_next)'
''',
}


def script(shell: str) -> str:
    return SCRIPTS[shell].lstrip("\n")


def told() -> list[tuple[str, str]]:
    """(shell, the command that sets it up). PowerShell 5.1 would write UTF-16 behind the text of a profile with `>>`, Add-Content does not."""
    return [("PowerShell", "if (!(Test-Path $PROFILE)) { New-Item $PROFILE -Force | Out-Null }; pah completion powershell | Add-Content $PROFILE"),
            ("bash", "pah completion bash >> ~/.bashrc"), ("zsh", "pah completion zsh >> ~/.zshrc"),
            ("fish", "pah completion fish > ~/.config/fish/completions/pah.fish")]


def answer() -> str:
    """What the script of a shell asks for: one line for each word that can come next, with what it is for behind a tab."""
    words = os.environ.get(WORDS, "").split(BETWEEN)
    # bash takes --format=json for three words
    at = next((i for i, w in enumerate(words) if w == "=" and i and words[i - 1].startswith("--")), 0)
    if at:
        words[at:at + 1] = [] if at + 1 < len(words) else [""]
    found, files = candidates(words)
    return "".join(f"{word}\t{' '.join(what.split()) or word}\n" for word, what in found[:_MOST]) + (f"{FILES}\n" if files else "")


def candidates(words: list[str]) -> tuple[list[tuple[str, str]], bool]:
    """(what can stand in the place of the last word, whether a file can)."""
    from .cli import _parser

    *before, now = words
    parser, known = _parser(before[0] if before else "")
    commands = _of(parser)
    if not before:
        found = [(name, about) for name, about in commands if name not in ("hook", "mcp")] + [("help", say("every command, by what you want to do", "모든 명령을 하려는 일에 따라"))]
        return _fitting(found if not now.startswith("-") else _options(parser, []), now), not now.startswith("-")
    if before[0] == "help":
        return _fitting(commands, now) if len(before) == 1 else [], False
    if before[0] not in known:
        return [], True  # pah ./some-folder
    here, path, taken, waits, rest = _sub(parser, before[0]), [before[0]], 0, None, before[1:]
    for word in rest:
        if word == "--":
            return [], True  # another program's words
        if waits is not None and not word.startswith("-"):
            waits = waits if waits.nargs in ("*", "+") else None
            continue
        waits = None
        if word.startswith("-") and len(word) > 1:
            name, given, _ = word.partition("=")
            option = here._option_string_actions.get(name)
            waits = option if option is not None and not given and option.nargs != 0 else None
            continue
        place = _place(here, taken)
        if place is None:
            continue
        if _is_sub(place):
            if word not in place.choices:
                return [], False
            here, taken = place.choices[word], 0
            path.append(word)
        else:
            path.append(word)
            taken += 1
    if waits is not None:
        found, files = _values(waits, path)
        return _fitting(found, now), files
    if now.startswith("-"):
        name, given, start = now.partition("=")
        if given:
            found, files = _values(here._option_string_actions.get(name), path)
            return [(f"{name}={word}", what) for word, what in _fitting(found, start)], files
        return _fitting(_options(here, rest), now), False
    place = _place(here, taken)
    if place is None:
        return _fitting(_options(here, rest), now) if not now else [], False
    found, files = (_of(here), False) if _is_sub(place) else _values(place, path)
    if not found and not files:
        found = _options(here, rest) if not now else []
    return _fitting(found, now), files


def _fitting(found: list[tuple[str, str]], now: str) -> list[tuple[str, str]]:
    return [(word, what) for word, what in found if word.lower().startswith(now.lower())]


def _is_sub(action) -> bool:
    return hasattr(action, "_choices_actions")


def _sub(parser, name: str):
    return next(a for a in parser._actions if _is_sub(a)).choices[name]


def _of(parser) -> list[tuple[str, str]]:
    """The commands below this one with what they do."""
    return [(choice.dest, _said(choice.help)) for action in parser._actions if _is_sub(action) for choice in action._choices_actions]


def _place(parser, taken: int):
    """The argument without a dash that comes after `taken` others."""
    places = [a for a in parser._actions if not a.option_strings]
    if taken < len(places):
        return places[taken]
    return places[-1] if places and places[-1].nargs in ("*", "+") else None


def _options(parser, said: list[str]) -> list[tuple[str, str]]:
    out = []
    for action in parser._actions:
        if action.option_strings and action.help != "==SUPPRESS==" and (action.__class__.__name__ == "_AppendAction" or not set(action.option_strings) & {w.partition("=")[0] for w in said}):
            out.append((max(action.option_strings, key=len), _said(action.help)))
    return out


def _said(text: str | None) -> str:
    """The first part of a help text: what fits beside a word."""
    whole = lang.of_message(text, lang.now()) if text else ""
    return whole if len(whole) <= 100 else re.split(r"(?<=[^\s.]{2})[.:;](?:\s|$)|, |\s\(", whole[:160])[0][:100]


def _values(action, path: list[str]) -> tuple[list[tuple[str, str]], bool]:
    """(what can stand here, whether a file can)."""
    if action is None:
        return [], False
    if action.choices and not _is_sub(action):
        whole = lang.of_message(action.help, lang.now()) if action.help else ""  # "list: the latest ones; show: one of them"
        about = dict(re.findall(r"(?:^|[;,]\s)([\w-]+):\s(.+?)(?=[;,]\s[\w-]+:\s|$)", whole)) if not action.option_strings else {}
        return [(str(choice), about.get(str(choice), "")) for choice in action.choices], False
    if action.metavar == "FILE" or action.dest in ("target", "old", "new", "file", "path", "cwd", "output", "out", "key") and path[0] != "quarantine":
        return [], not (path[:2] == ["shield", "add"] and action.dest == "path")
    if action.option_strings:
        return [], False
    try:
        found = _HERE.get((path[0], action.dest), lambda path: [])(path)
    except Exception:  # noqa: BLE001 - a damaged file on this computer: then nothing comes up, and the Tab key does no harm
        found = []
    return [(word, what or word) for word, what in found if _PLAIN.fullmatch(word)], path == ["quarantine", "add"]


def _sessions(path: list[str]) -> list[tuple[str, str]]:
    from time import localtime, strftime

    from .outline import counted
    from .screen import at_home
    from .session import sessions

    rows = sessions(20) if path[1:] in (["show"], ["clear"]) else []
    out = [("latest", say("the last one", "가장 최근 것"))] if rows and path[1] == "show" else []
    for row in rows:
        steps = say(counted(row["steps"], "step"), f"단계 {row['steps']}개")
        out.append((row["id"][:12], "  ".join((strftime("%m-%d %H:%M", localtime(row["last"])), steps, at_home(row["cwd"])))))
    return out


def _shields(path: list[str]) -> list[tuple[str, str]]:
    from .shields import load

    return [(s["id"], str(s.get("reason") or "")) for s in load()]


def _incidents(path: list[str]) -> list[tuple[str, str]]:
    from .incidents import catalog, in_words

    return [(i.id, in_words(i, lang.now()).name) for i in catalog()] if path[1:] in (["show"], ["check"]) else []


def _servers(path: list[str]) -> list[tuple[str, str]]:
    from .gate import every
    from .gatesetup import configured, original
    from .screen import at_home

    if path[1:2] in (["install"], ["uninstall"]):
        return [(name, at_home(file)) for file, name, spec in configured() if (original(spec) is None) == (path[1] == "install") and name not in path[2:]]
    return [(name, say("behind the gate", "관문 뒤에 있음")) for name in every()] if len(path) == 2 else []


def _quarantined(path: list[str]) -> list[tuple[str, str]]:
    from .protect import quarantined

    return [(q["id"], str(q.get("original") or "")) for q in quarantined()] if path[1:] in (["restore"], ["delete"]) else []


def _agents(path: list[str]) -> list[tuple[str, str]]:
    from .install import AGENT_NAMES
    from .start import NAMES

    return [(name, NAMES.get(name, name)) for name in AGENT_NAMES if name not in path]


_HERE = {("session", "id"): _sessions, ("shield", "id"): _shields, ("incident", "id"): _incidents, ("gate", "server"): _servers, ("quarantine", "target"): _quarantined,
         ("install", "agents"): _agents, ("uninstall", "agents"): _agents}
