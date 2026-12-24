"""The few programs of this computer that pah starts itself: git, an antivirus engine, ssh, a notifier.

What is being checked must never be what runs. Windows looks for a program in the current folder before it looks in PATH, and a PATH may
name a folder of the project as well (npm puts node_modules/.bin there). So a program is looked up here, in the full folders of PATH
only, and is started by its full path."""
from __future__ import annotations

import os
from pathlib import Path

_ENDINGS = (".com", ".exe", ".bat", ".cmd")


def _inside(folder: str, of: str) -> bool:
    """folder lies in the project `of`. A home folder or a drive is no project: a person's own programs lie there."""
    of = os.path.normcase(os.path.realpath(of))
    home = os.path.normcase(os.path.realpath(os.path.expanduser("~")))
    windows = os.path.normcase(os.path.realpath(os.environ.get("SystemRoot") or r"C:\Windows")) if os.name == "nt" else ""
    if (home + os.sep).startswith(of.rstrip("\\/") + os.sep) or windows and (of + os.sep).startswith(windows + os.sep):  # desktop apps start in System32
        return False
    return (os.path.normcase(os.path.realpath(folder)) + os.sep).startswith(of.rstrip("\\/") + os.sep)


def find(name: str, checked: str | os.PathLike | None = None) -> str | None:
    """The full path of a program, or None. checked: the folder being looked at, which has no say in what is started."""
    away = [str(p) for p in (checked, _here()) if p]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not folder or not os.path.isabs(folder) or "node_modules" in Path(folder).parts:
            continue
        for ending in _ENDINGS if os.name == "nt" else ("",):
            full = os.path.join(folder, name + ending)
            try:
                if os.path.isfile(full) and (os.name == "nt" or os.access(full, os.X_OK)) and not any(_inside(folder, p) for p in away):
                    return full
            except (OSError, ValueError):
                continue
    return None


def _here() -> str:
    try:
        return os.getcwd()
    except OSError:  # the folder was removed
        return ""


def powershell() -> str | None:
    full = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return full if os.path.isfile(full) else None


def git(checked: str | os.PathLike | None = None) -> list[str] | None:
    """git with everything off that a repository's own settings could start: hooks, a file watcher, a signature checker, a transport."""
    exe = find("git", checked)
    if not exe:
        return None
    out = [exe]
    for setting in ("core.fsmonitor=false", "core.hooksPath=" + os.devnull, "log.showSignature=false", "gpg.program=" + os.devnull, "gpg.ssh.program=" + os.devnull,
                    "gpg.x509.program=" + os.devnull, "core.pager=cat", "diff.external=", "core.sshCommand=" + os.devnull, "core.askPass=", "credential.helper="):
        out += ["-c", setting]
    return out


def quiet_env(**more: str) -> dict[str, str]:
    """The environment for git: no questions, no fetching of missing objects, nothing found in the current folder first."""
    return {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
            "NoDefaultCurrentDirectoryInExePath": "1", **more}
