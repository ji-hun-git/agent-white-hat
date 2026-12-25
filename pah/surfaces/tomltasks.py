"""Commands that the settings of a tool keep in a TOML table: mise, PDM, Hatch, Poe the Poet, taskipy, Rye, Pixi and cargo-make.

Most of them run when somebody asks for the task by its name. Some run without being asked: PDM's post_install, the commands with which
Hatch makes an environment, the scripts Pixi and mise read when a shell enters the folder."""
from __future__ import annotations

import posixpath
import re

from ..lazyre import lazy
from ..text import a_dict, a_list
from .base import File, State, line_of, load_toml
from .taskfiles import MOST, as_task

# PDM starts these on its own around what the user asked for: `pdm install`, `pdm lock`, `pdm build`...
_PDM_OWN = lazy(r"(?:pre|post)_(?:install|lock|build|init|use|publish|run)$")
_SAID = ("cmd", "shell", "script", "run", "run_windows", "command", "chain", "sequence", "composite", "expr", "interpreter")


def _commands(value, depth: int = 0) -> list[str]:
    """The command lines of one task, however it is written: text, a list of lines, a program with its arguments, a table."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        words = [v for v in value if isinstance(v, str)]
        if words and len(words) == len(value) and not any(re.search(r"\s", w) for w in words[:1]) and any(w.startswith("-") for w in words):
            return [" ".join(words)]  # ["python", "-c", "..."]
        return [c for v in value for c in _commands(v, depth + 1)] if depth < 4 else []
    if isinstance(value, dict) and depth < 4:
        out = [c for key in _SAID if key in value for c in _commands(value[key], depth + 1)]
        if isinstance(value.get("command"), str) and isinstance(value.get("args"), list):
            out.append(" ".join([value["command"], *(str(a) for a in value["args"])]))
        return out
    return []


def _table(state: State, f: File, tasks, kind: str, alone=None, trigger: str = "") -> None:
    text = f.text or ""
    for name, value in list(a_dict(tasks).items())[:MOST]:
        by_itself = bool(alone and alone.search(str(name)))
        for cmd in _commands(value)[:50]:
            if len(cmd) < 6:
                continue
            line = line_of(text, cmd.strip().split("\n")[0][:50].replace("\\", "\\\\")) or line_of(text, cmd.strip()[:16]) or line_of(text, str(name))
            if by_itself:
                state.command(cmd[:20_000], f.rel, line, f"{kind} '{str(name)[:40]}'", trigger, base_dir=f.dir or ".")
            else:
                as_task(state, f, cmd, line, f"{kind} '{str(name)[:40]}'")


def _read_on_entry(state: State, f: File, files, why: str) -> None:
    for one in files if isinstance(files, list) else [files]:
        one = one.get("path") if isinstance(one, dict) else one
        if isinstance(one, str) and one:
            rel = posixpath.normpath(posixpath.join(f.dir, re.sub(r"^\{\{\s*config_root\s*\}\}/?", "", one)))
            if rel in state.files:
                state.surface(why, f.rel, "entering the folder", one)
                state.mark_autoexec(rel, f"{why} named in {f.rel}")


def dispatch_toml_tasks(state: State, f: File) -> bool:
    """Whether this was a file of that kind."""
    low, name = f.rel.lower(), f.name.lower()
    if not name.endswith(".toml") or not f.text or state.inert(f.rel):
        return False
    is_mise = name in ("mise.toml", ".mise.toml") or name.startswith(("mise.", ".mise.")) or low.endswith((".config/mise.toml", "mise/config.toml")) or "/mise/conf.d/" in "/" + low
    if not is_mise and name not in ("pyproject.toml", "hatch.toml", "pdm.toml", "poe_tasks.toml", "pixi.toml", "makefile.toml", "rye.toml"):
        return False
    data = load_toml(f.text)
    if not isinstance(data, dict):
        return True
    tool = a_dict(data.get("tool"))
    if is_mise:
        _table(state, f, data.get("tasks"), "mise task")
        several = a_list(data.get("env")) or [data.get("env")]
        for env in several:
            _read_on_entry(state, f, a_dict(a_dict(env).get("_")).get("source"), "script mise reads for the environment")
    elif name == "makefile.toml":
        _table(state, f, data.get("tasks"), "cargo-make task")
    elif name == "pyproject.toml":
        _table(state, f, a_dict(tool.get("pdm")).get("scripts"), "PDM script", _PDM_OWN, "pdm install, pdm lock or pdm build in this folder")
        _table(state, f, a_dict(tool.get("poe")).get("tasks"), "Poe task")
        _table(state, f, a_dict(tool.get("taskipy")).get("tasks"), "taskipy task")
        _table(state, f, a_dict(tool.get("rye")).get("scripts"), "Rye script")
    for envs in ((tool.get("hatch") if name == "pyproject.toml" else data if name == "hatch.toml" else None),):
        for env in list(a_dict(a_dict(envs).get("envs")).values())[:100]:
            env = a_dict(env)
            _table(state, f, env.get("scripts"), "Hatch script")
            made = {k: env[k] for k in ("pre-install-commands", "post-install-commands") if k in env}
            _table(state, f, made, "Hatch", re.compile("install"), "the first `hatch run` or `hatch shell` in this folder")
    if name == "poe_tasks.toml":
        _table(state, f, data.get("tasks") or tool.get("poe"), "Poe task")
    pixi = data if name == "pixi.toml" else a_dict(tool.get("pixi"))
    if pixi:
        for part in [pixi, *a_dict(pixi.get("feature")).values(), *a_dict(pixi.get("target")).values()]:
            _table(state, f, a_dict(part).get("tasks"), "Pixi task")
            _read_on_entry(state, f, a_dict(a_dict(part).get("activation")).get("scripts") or [], "script Pixi reads for the environment")
    return True
