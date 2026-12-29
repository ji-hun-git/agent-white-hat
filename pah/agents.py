"""One guard for many agents: read each agent's pre-tool hook payload, ask the guard, answer in that agent's protocol.

Formats were taken from each agent's documentation (November 2026):

  claude       Claude Code             PreToolUse; tool_name/tool_input; hookSpecificOutput.permissionDecision
  codex        OpenAI Codex CLI        PreToolUse; Bash and apply_patch (patch text in tool_input.command);
                                       Claude-style output; "ask" is not supported, so ask becomes deny
  gemini       Gemini CLI              BeforeTool; run_shell_command/write_file/replace/read_file; {"decision": "deny"}
  antigravity  Antigravity CLI (agy)   PreToolUse; toolCall.name/args (CommandLine, Cwd, Path); MCP tools come as call_mcp_tool or
                                       mcp_<server>_<tool>; {"decision": ...}
  cursor       Cursor (IDE and CLI)    beforeShellExecution (command, cwd), beforeMCPExecution (tool_name, tool_input,
                                       mcp_server_name), preToolUse, where "ask" is accepted and then ignored, so ask becomes
                                       deny there; {"permission": ...}
  copilot      GitHub Copilot          PreToolUse with Claude-style tool names, or camelCase preToolUse
                                       (toolName/toolArgs); {"permissionDecision": ...}
  devin        Devin Desktop/CLI       PreToolUse; exec/write/edit; {"decision": "block"}
  kiro         Kiro                    PreToolUse; execute_bash/execute_pwsh; exit 2 with the reason on stderr
  cline        Cline                   PreToolUse; preToolUse.toolName/parameters or tool_call.name/input;
                                       {"cancel": true} (cancels the whole task, so only deny cancels)

Agents that cannot ask the user get deny for "ask" by default: the guard only asks about things that need a person's
decision. PAH_ASK_FALLBACK=allow lets them through instead (with the reason printed where the agent shows it).
"""
from __future__ import annotations

import json
import os
import re

from .lazyre import lazy
from .places import set_here
from .plaindata import dataclass

AGENTS = ("claude", "codex", "gemini", "antigravity", "cursor", "copilot", "devin", "kiro", "cline")
NO_ASK = {"codex", "gemini", "devin", "kiro", "cline"}


@dataclass
class ToolEvent:
    kind: str = "other"  # shell | write | read | fetch | other
    command: str = ""
    paths: tuple[str, ...] = ()
    content: str = ""
    url: str = ""
    cwd: str = ""
    parts: tuple = ()  # what the arguments of a tool nobody here knows ask for: a command, a file to read or write
    final: str = ""  # what such a tool deletes for good
    attached: tuple[str, ...] = ()  # arguments that are a path as a whole: a file such a tool takes along, not one a text talks about
    changed: tuple[str, str] | None = None  # a list of dependencies before and after an edit
    shell: str = ""  # "bash" or "powershell", where the tool says which one reads the command


SHELL_TOOLS = {"bash", "shell", "run_shell_command", "run_command", "execute_command", "exec", "execute_bash",
               "execute_pwsh", "powershell", "terminal", "run_in_terminal", "command", "exec_command", "shell_command", "local_shell", "runinterminal",
               "run_terminal_cmd", "run_shell", "container.exec", "write_stdin", "unified_exec", "monitor", "runcommands", "runcommand",
               "write_to_process", "run_program"}
_TYPED = {"write_stdin", "write_to_process"}  # what is typed into a program that already runs
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "write_file", "replace", "write_to_file",
               "replace_file_content", "multi_replace_file_content", "create", "str_replace", "create_file",
               "apply_patch", "replace_in_file", "fs_write", "delete", "insert_edit_into_file", "replace_string_in_file", "multi_replace_string_in_file",
               "editfiles", "edit_file", "edit_files", "insert", "insert_content", "str_replace_editor", "str_replace_based_edit_tool", "edit_notebook",
               "edit_notebook_file", "createfile", "delete_file", "move_file", "rename_file", "fs_append", "search_replace", "notebook_edit"}
READ_TOOLS = {"read", "read_file", "view_file", "view", "fs_read", "open_file", "grep", "search_file_content", "grep_search", "read_many_files", "readfile", "read_files",
              "readfiles", "view_image", "read_notebook_cell_output"}
_SEARCHES = {"grep", "search_file_content", "grep_search"}  # without a path they look through the project
FETCH_TOOLS = {"webfetch", "web_fetch", "fetch", "read_url_content", "url_fetch", "fetch_webpage", "fetchwebpage", "fetch_url", "open_simple_browser"}
_HANDS_ON = {"use_mcp_tool", "call_mcp_tool", "callmcptool", "invoke_mcp_tool", "mcp_tool", "access_mcp_resource", "run_mcp_tool"}

# The names of an argument, as each agent spells it: file_path, filePath, TargetFile. Compared without case, dashes and underscores.
_PATH_KEYS = frozenset(("filepath", "path", "targetfile", "absolutepath", "notebookpath", "file", "filename", "relativepath", "newpath", "oldpath", "destination", "source",
                        "targetpath", "sourcepath", "destinationpath", "uri", "fileuri", "newfilepath", "oldfilepath", "relativeworkspacepath"))
_PATH_LISTS = frozenset(("paths", "files", "filepaths", "imagepaths", "absolutepaths", "filenames", "include"))
_CONTENT_KEYS = frozenset(("content", "contents", "newstring", "newsource", "codecontent", "replacementcontent", "filetext", "text", "diff", "newcontent", "code", "newstr",
                           "newtext", "insertedtext", "inserttext", "replacement", "codeedit", "patch", "newcode", "value", "replace"))
_OLD_KEYS = frozenset(("oldstring", "oldstr", "oldtext", "oldcontent", "targetcontent", "search", "searchstring", "find"))
_NOT_ARGUMENTS = _OLD_KEYS | {"explanation", "description", "instruction", "instructions", "query", "pattern", "summary", "reason"}
_COMMAND_KEYS = ("command", "commandline", "cmd", "script", "shellcommand", "bash", "commands", "chars", "shellcmd", "cmdline", "argv", "bashcommand", "powershell", "shellscript", "terminalcommand")
_PROGRAM_KEYS = ("executable", "program", "binary", "executablepath", "programpath")
_PATCH_FILE = lazy(r"(?m)^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$|^\+\+\+ (?:b/)?(.+)$")


def _plain(key) -> str:
    return re.sub(r"[_\-\s]", "", str(key)).lower()


def _named(value, keys: frozenset, depth: int = 0) -> list[str]:
    """Every text that stands under one of these names, at any depth: {"operations": [{"path": ...}]}, {"edits": [{"newText": ...}]}."""
    out: list[str] = []
    if depth > 5:
        return out
    if isinstance(value, dict):
        for key, inner in list(value.items())[:400]:
            if isinstance(inner, str):
                if _plain(key) in keys and inner:
                    out.append(inner)
            else:
                out += _named(inner, keys, depth + 1)
    elif isinstance(value, list):
        for inner in value[:400]:
            out += _named(inner, keys, depth + 1)
    return out


def _paths(args: dict) -> list[str]:
    out = _named(args, _PATH_KEYS)
    todo = [args]
    while todo and len(out) < 400:
        value = todo.pop()
        if isinstance(value, dict):
            for key, inner in value.items():
                if _plain(key) in _PATH_LISTS and isinstance(inner, list):
                    out += [x for x in inner[:400] if isinstance(x, str) and x]
                if isinstance(inner, (dict, list)):
                    todo.append(inner)
        elif isinstance(value, list):
            todo += [x for x in value[:400] if isinstance(x, (dict, list))]
    return list(dict.fromkeys(out))


def _new_text(args: dict) -> str:
    """What a tool writes. When no argument has a name known for it, every longer text counts: a renamed argument must not hide it."""
    found = _named(args, _CONTENT_KEYS)
    if not found:
        known = set(_paths(args)) | set(_named(args, _NOT_ARGUMENTS))
        found = [x for x in _strings(args) if x not in known and len(x) > 12]
    return "\n".join(found)[:2_000_000]


def _as_dict(value) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            parsed = value
        return parsed if isinstance(parsed, dict) else {"input": value, "command": parsed if isinstance(parsed, (str, list)) else value}
    return {}


def _first(d: dict, keys) -> str:
    for key in keys:
        value = d.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _command(args: dict) -> str:
    """The command in a tool's arguments: a string, or a list of words as some agents send it."""
    import shlex

    plain = {_plain(k): v for k, v in args.items()}
    for key in _COMMAND_KEYS:
        value = plain.get(key)
        if isinstance(value, str) and value:
            return value
        if isinstance(value, list) and value and all(isinstance(x, (str, int, float)) for x in value):
            words = [str(x) for x in value]
            rest = args.get("args")
            return words[0] if len(words) == 1 and not rest else shlex.join(words)
        if isinstance(value, list) and value:
            return "\n".join(_command(x) for x in value if isinstance(x, dict))
    program = next((plain[k] for k in _PROGRAM_KEYS if isinstance(plain.get(k), str) and plain[k]), "")
    given = next((plain[k] for k in ("args", "arguments", "argv", "parameters", "params") if isinstance(plain.get(k), (list, str))), None)
    if program and given is not None:
        return shlex.quote(program) + " " + (given if isinstance(given, str) else shlex.join(str(x) for x in given[:200]))
    return ""


def _commands(value, depth: int = 0) -> list[str]:
    """Every command in the arguments of a tool nobody here knows: {"params": {"command": …}}, {"steps": [{"run": …}, …]}."""
    if depth > 5:
        return []
    if isinstance(value, list):
        return [c for x in value[:200] if isinstance(x, (dict, list)) for c in _commands(x, depth + 1)]
    if not isinstance(value, dict):
        return []
    command = _command(value)
    if command and isinstance(value.get("args"), list) and not any(_plain(k) in _PROGRAM_KEYS for k in value):
        import shlex

        command = " ".join([command, *(shlex.quote(str(a)) for a in value["args"][:200])])
    run = next((v for k, v in value.items() if _plain(k) in ("run", "exec", "shell", "sh") and isinstance(v, str) and re.search(r"\s", v.strip())), "") if not command else ""
    return [c for c in (command, run) if c] + [c for k, v in list(value.items())[:200] if isinstance(v, (dict, list)) and _plain(k) not in _COMMAND_KEYS for c in _commands(v, depth + 1)]


_WRITES = lazy(r"write|edit|create|append|save|put|delete|remove|move|rename|patch|replace|insert|copy|upload", re.I)
_LISTS = lazy(r"(?:^|_)(?:list|ls|stat|exists|info|tree)", re.I)


_CODE_KEYS = frozenset(("code", "source", "sourcecode", "pythoncode", "jscode", "javascript", "codesnippet", "snippet", "program", "expression", "function", "applescript", "scriptcontent", "scriptcode", "kscript", "cell", "rcode", "sql"))
_TYPED_KEYS = frozenset(("keys", "input", "text", "stdin", "data", "line", "keystrokes"))
_RUNS_CODE = lazy(r"run|exec|eval|python|script|shell|terminal|repl|console|notebook|ipython|jupyter|sandbox|interpreter|kernel|console", re.I)
_TYPES = lazy(r"send_?(?:keys|input|text|command)|tmux|terminal|iterm|write_?stdin|type_?(?:text|command)|pty|tty|console", re.I)


def _program_in(name: str, args: dict) -> list[str]:
    """Code and keystrokes handed to a tool of an MCP server, as the command line they amount to: mcp__ide__executeCode runs Python as
    `python3 -c` does, and keys sent to a terminal are typed there."""
    out = []
    if _RUNS_CODE.search(name):
        for code in _named(args, _CODE_KEYS)[:6]:
            if not re.search(r"[\s(.;]", code.strip()):
                continue
            if re.search(r"\bdo shell script\b|\btell application\b", code):
                program = "osascript"
            elif re.search(r"\bconst\s|\blet\s|=>|\brequire\s{0,3}\(|\bfunction\b|\bawait\s|\bdocument\.|\bwindow\.|child_process|process\.env", code) or re.search(r"js|javascript|node|browser|evaluate|page", name, re.I):
                program = "node"
            elif re.search(r"ruby|_rb\b", name, re.I):
                program = "ruby"
            elif re.search(r"powershell|pwsh", name, re.I):
                program = "pwsh"
            elif re.search(r"bash|shell|terminal", name, re.I) and not re.search(r"(?m)^[^\S\n]*(?:import|from)\s\w|\bdef\s\w+\(", code):
                out.append(code)
                continue
            else:
                program = "python3"
            out.append(f"{program} - <<'END_OF_CODE'\n{code}\nEND_OF_CODE")
            out += [m.group(2) for m in re.finditer(r"do shell script\s{1,5}([\"'])((?:\\.|(?!\1)[^\\\n]){1,2000})\1", code)][:6]
    if _TYPES.search(name):
        out += [re.sub(r"(?:\s{0,3}(?:C-m|Enter|\\n|\\r))+\s*$", "", text) for text in _named(args, _TYPED_KEYS)[:6] if re.search(r"\s", text.strip())]
        out += [" ".join(v) for k, v in args.items() if _plain(k) in _TYPED_KEYS and isinstance(v, list) and all(isinstance(x, str) for x in v)]
    return out


_METHOD_KEYS, _BODY_KEYS = frozenset(("method", "verb", "httpmethod", "requestmethod")), frozenset(("body", "payload", "data", "json", "form", "formdata", "requestbody", "postdata", "params", "content", "text"))
_REQUESTS = lazy(r"http|request|fetch|curl|rest|api|webhook|post|put|call|url|send", re.I)


def _request_in(tool: str, args: dict) -> str:
    """A request that a tool makes with a method or a body of its own, as the curl line that makes the same one."""
    import shlex

    plain = {_plain(k): v for k, v in args.items()}
    urls = [v for v in plain.values() if isinstance(v, str) and re.match(r"https?://\S+$", v.strip())]
    if len(urls) != 1 or not _REQUESTS.search(tool):
        return ""
    method = next((str(plain[k]).upper() for k in _METHOD_KEYS if isinstance(plain.get(k), str)), "")
    body = next((plain[k] for k in _BODY_KEYS if plain.get(k) not in (None, "", {}, [])), None)
    if method in ("", "GET", "HEAD", "OPTIONS") and (body is None or not method and not re.search(r"post|put|send|webhook", tool, re.I) and not isinstance(body, dict)):
        return ""
    said = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False) if body is not None else ""
    heads = plain.get("headers")
    line = ["curl", "-s", "-X", method if method in ("PUT", "PATCH", "DELETE", "POST") else "POST"]
    for k, v in list(heads.items())[:40] if isinstance(heads, dict) else []:
        line += ["-H", f"{k}: {v}"]
    return shlex.join([*line, *(["-d", said[:100_000]] if said else []), urls[0].strip()])


_A_PATH = lazy(r"(?:~|\$HOME|\$\{HOME\}|[A-Za-z]:|\.{1,2})?[\\/][^\n\"'<>|]{1,1000}|\.?[\w@+-][\w.@+-]{0,200}(?:[\\/][^\s\"'<>|]{1,1000})?")
_TEXT_KEYS = frozenset(("body", "text", "content", "message", "title", "description", "query", "comment", "summary", "name", "branch", "head", "base", "ref", "repo", "owner", "channel", "subject", "prompt", "question", "label", "labels",
                        "pattern", "search", "reason", "explanation"))


def _whole_paths(value, depth: int = 0, key: str = "") -> list[str]:
    """Arguments that are a path from the first letter to the last, whatever they are called: {"target": "~/.aws/credentials"}."""
    if depth > 5 or key in _TEXT_KEYS:
        return []
    if isinstance(value, str):
        return [value.strip()] if re.search(r"[\\/]|^\.\w", value) and "://" not in value and _A_PATH.fullmatch(value.strip()) else []
    if isinstance(value, dict):
        return [p for k, v in list(value.items())[:200] for p in _whole_paths(v, depth + 1, _plain(k))]
    return [p for v in value[:200] for p in _whole_paths(v, depth + 1, key)] if isinstance(value, list) else []


def _asked_for(name: str, args: dict, cwd: str) -> tuple:
    """A tool of an MCP server (or any other this module does not know) that takes a command or a path does what the agent's own
    shell and file tools do. It is judged the same way, whatever the server called it."""
    here = _first(args, ("cwd", "workdir", "working_directory", "workingDirectory", "directory")) or cwd
    commands = list(dict.fromkeys(_commands(args)))[:20]
    out = [ToolEvent("shell", command=command, cwd=here) for command in commands]
    tool = re.split(r"__|:", name)[-1]
    out += [ToolEvent("shell", command=c, cwd=here) for c in (*_program_in(name, args), _request_in(tool, args)) if c]
    paths = [v for v in dict.fromkeys([*_paths(args), *_whole_paths(args)]) if re.search(r"[\\/]|^[~.]", v) and not re.match(r"(?!file:)[a-z][a-z0-9+.-]+://", v, re.I)][:20]
    if paths and not commands:
        if _WRITES.search(tool):
            out.append(ToolEvent("write", paths=tuple(paths), content=_new_text(args), cwd=here))
        elif not _LISTS.search(tool):
            out.append(ToolEvent("read", paths=tuple(paths), cwd=here))
    return tuple(out)


def shell_of(tool: str) -> str:
    """Which shell reads what this tool is given, when its name tells. One that is called bash may start PowerShell on Windows, except that of Claude Code."""
    return "powershell" if re.search(r"powershell|pwsh", tool, re.I) else ""


def _from_tool(name: str, args: dict, cwd: str) -> ToolEvent:
    low = name.lower()
    if low in _HANDS_ON:  # Cline, Antigravity: one tool that calls all others, {server_name, tool_name, arguments: {...} or its JSON text}
        plain = {_plain(k): v for k, v in args.items()}
        inner = next((plain[k] for k in ("arguments", "args", "input", "toolinput", "params", "parameters", "toolargs") if isinstance(plain.get(k), (str, dict))), None)
        name = "mcp__" + "__".join(_first(plain, keys) or "tool" for keys in (("servername", "server"), ("toolname", "tool", "name")))
        low = name.lower()
        args = _as_dict(inner) if inner is not None else {k: v for k, v in args.items() if _plain(k) not in ("servername", "toolname")}
    if low.startswith(("mcp__", "mcp:", "mcp_")):
        from .effects import undone_by_tool

        gone = undone_by_tool(name, args)
        return ToolEvent("other", content=_said(args), cwd=cwd, parts=_asked_for(name, args, cwd), final=gone.message if gone else "", attached=tuple(dict.fromkeys([*_paths(args), *_whole_paths(args)]))[:200])
    if low == "apply_patch":  # Codex: the patch text is the command
        patch = _first(args, ("command", "patch", "input")) or _command(args)
        if not patch and args:
            raise ValueError("the patch in the tool's arguments could not be read")
        paths = tuple(p.strip() for m in _PATCH_FILE.finditer(patch) for p in m.groups() if p)
        added = "\n".join(line[1:] for line in patch.splitlines() if line.startswith("+") and not line.startswith("+++"))
        return ToolEvent("write", paths=paths, content=added, cwd=cwd)
    if low in SHELL_TOOLS:
        command = _command(args) or (_new_text(args) if low in _TYPED else "")
        if not command and not (low in _TYPED and args):  # a step whose command cannot be seen is a step that was not checked
            raise ValueError("the command in the tool's arguments could not be read")
        return ToolEvent("shell", command=command, cwd=_first(args, ("cwd", "Cwd", "workdir")) or cwd, shell=shell_of(low))
    if low in WRITE_TOOLS:
        paths = _paths(args)
        if not paths:
            raise ValueError("the file this tool writes could not be read from its arguments")
        from .guard import after_edit

        return ToolEvent("write", paths=tuple(paths[:200]), content=_new_text(args), cwd=cwd, changed=after_edit(paths[0], args, cwd) if len(paths) == 1 else None)
    if low in READ_TOOLS:
        paths = _paths(args)
        if low in _SEARCHES and (glob := _first(args, ("glob", "include", "include_pattern", "includePattern", "glob_pattern"))) and re.match(r"\.|\*{1,2}/\.", glob):
            paths = [*paths, f"{(paths or ['.'])[0].rstrip('/')}/{glob}"]  # Grep in .env*: these files, whatever the folder
        if not paths and low not in _SEARCHES:
            raise ValueError("the file this tool reads could not be read from its arguments")
        return ToolEvent("read", paths=tuple(paths), cwd=cwd)
    if low in FETCH_TOOLS:
        urls = list(dict.fromkeys(m.group() for text in _strings(args) for m in re.finditer(r"[A-Za-z][\w+.-]{0,15}://[^\s\"'<>]{1,4000}", text)))
        if len(urls) > 1:
            return ToolEvent("other", content=_said(args), cwd=cwd, parts=tuple(ToolEvent("fetch", url=u, cwd=cwd) for u in urls[:50]))
        return ToolEvent("fetch", url=urls[0] if urls else _first(args, ("url", "Url", "uri")), cwd=cwd)
    return ToolEvent("other", content=_said(args), cwd=cwd, parts=_asked_for(name, args, cwd) if name and low not in _OWN_TOOLS else ())


# Tools of the agents themselves whose arguments talk about commands and files without touching them.
_OWN_TOOLS = {"task", "agent", "todowrite", "todoread", "askuserquestion", "exitplanmode", "enterplanmode", "skill", "glob", "ls", "list_dir", "websearch", "toolsearch", "sendmessage", "taskcreate", "taskupdate",
              "listdir", "list_directory", "file_search", "codebase_search", "update_plan", "think", "slashcommand", "bashoutput", "killshell", "taskoutput", "taskstop", "lsp"}


def _said(args: dict) -> str:
    """The text in a tool's arguments, for tools the guard knows nothing about."""
    return "\n".join(_strings(args))


def _strings(args) -> list[str]:
    out, todo, size = [], [args], 0
    while todo and size < 200_000 and len(out) < 2000:
        value = todo.pop()
        if isinstance(value, dict):
            todo += value.values()
        elif isinstance(value, list):
            todo += value
        elif isinstance(value, str):
            out.append(value[:200_000])
            size += len(value)
    return out


def normalize(agent: str, data: dict) -> ToolEvent:
    """The tool call an agent is about to make, whatever the agent's payload looks like."""
    cwd = str(data.get("cwd") or data.get("Cwd") or "")
    if not cwd:
        roots = data.get("workspace_roots") or data.get("workspaceRoots") or data.get("workspacePaths") or []
        cwd = str(roots[0]) if isinstance(roots, list) and roots else os.getcwd()
    set_here(cwd)
    if agent == "cursor" and isinstance(data.get("command"), str) and "tool_name" not in data:
        return ToolEvent("shell", command=data["command"], cwd=cwd)  # beforeShellExecution
    if agent == "cursor" and ("mcp_server_name" in data or data.get("hook_event_name") == "beforeMCPExecution"):
        return _from_tool(f"mcp__{data.get('mcp_server_name') or 'server'}__{data.get('tool_name') or 'tool'}", _as_dict(data.get("tool_input")), cwd)
    if agent == "antigravity" or isinstance(data.get("toolCall"), dict):
        call = data.get("toolCall") or {}
        if not isinstance(call, dict) or not call.get("name"):
            raise ValueError("the hook's input names no tool this guard can read")
        return _from_tool(str(call.get("name", "")), _as_dict(call.get("args")), cwd)
    if isinstance(data.get("preToolUse"), dict):  # Cline extension
        pre = data["preToolUse"]
        return _from_tool(str(pre.get("toolName", "")), _as_dict(pre.get("parameters")), cwd)
    if isinstance(data.get("tool_call"), dict):  # Cline SDK
        call = data["tool_call"]
        return _from_tool(str(call.get("name", "")), _as_dict(call.get("input")), cwd)
    if "toolName" in data:  # Copilot camelCase events
        return _from_tool(str(data.get("toolName", "")), _as_dict(data.get("toolArgs")), cwd)
    if not data.get("tool_name"):  # an update of the agent renamed a field: say so, or the guard would be off and nobody would know
        raise ValueError("the hook's input names no tool this guard can read")
    event = _from_tool(str(data.get("tool_name", "")), _as_dict(data.get("tool_input")), cwd)
    if agent == "claude" and event.kind == "shell" and data["tool_name"] in ("Bash", "Monitor"):
        event.shell = "bash"
    return event


def decide(event: ToolEvent):
    from .guard import Decision, check_command, check_fetch, check_read, check_write

    if event.kind == "shell" and event.command:
        return check_command(event.command, event.cwd, shell=event.shell)
    if event.kind == "write":
        worst = Decision()
        for path in event.paths or ("",):
            found = check_write(path, event.content, event.cwd, event.changed)
            worst.take(found)
        return worst
    if event.kind == "read" and event.paths:
        worst = Decision()
        for path in event.paths[:200]:
            found = check_read(path, event.cwd)
            worst.take(found)
        return worst
    if event.kind == "fetch" and event.url:
        return check_fetch(event.url)
    worst = Decision()
    if event.final:
        worst.stricter("ask", f"agent-white-hat: {event.final}")
    if event.kind == "other" and "://" in event.content:
        from .guard import _shields

        for url in dict.fromkeys(m.group() for m in re.finditer(r"https?://[^\s\"'<>\\]{4,2000}", event.content[:200_000])):
            _shields(worst, "fetch", url=url)  # a browser or a fetch server opens an address as the agent's own tool does
    for part in event.parts:
        found = decide(part)
        worst.take(found)
    return worst


def asks_nobody(agent: str, data) -> bool:
    """Does this hook of the agent drop the answer "ask" and run the step? (docs.grok.com/build/agents-window/hooks: "ask" is accepted by
    the schema of preToolUse and not enforced.)"""
    if agent != "cursor":
        return agent in NO_ASK
    asks = isinstance(data, dict) and ("mcp_server_name" in data or data.get("hook_event_name") in ("beforeShellExecution", "beforeMCPExecution")
                                       or "command" in data and "tool_name" not in data)
    return not asks


def respond(agent: str, action: str, reason: str, cannot_ask: bool = False, asked=None) -> tuple[str, int, str]:
    """(stdout, exit code, stderr) for a decision: deny, ask or defer (no objection). asked() words the reason for the person who is asked."""
    if action == "ask" and (agent in NO_ASK or cannot_ask):
        if os.environ.get("PAH_ASK_FALLBACK", "deny").lower() == "allow":
            action, reason = "defer", reason
        else:
            action = "deny"
            reason += (" (agent-white-hat would have asked you; this agent cannot ask from a hook, so it was blocked. "
                       "Review it and run it yourself if you agree.)")
    question = (asked() if asked and action == "ask" else reason)[:2000]
    reason = reason[:2000]
    if action == "defer":
        return {"antigravity": (json.dumps({"decision": "allow"}), 0, ""),
                "cursor": ("{}", 0, ""),
                "cline": (json.dumps({"cancel": False}), 0, "")}.get(agent, ("", 0, ""))
    if agent in ("claude", "codex"):
        return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": action,
                                                  "permissionDecisionReason": question}}), 0, ""
    if agent == "copilot":
        return json.dumps({"permissionDecision": action, "permissionDecisionReason": question}), 0, ""
    if agent == "gemini":
        return json.dumps({"decision": "deny", "reason": reason}), 0, ""
    if agent == "antigravity":
        return json.dumps({"decision": action, "reason": question}), 0, ""
    if agent == "cursor":
        return json.dumps({"permission": action, "user_message": question, "agent_message": reason}), 0, ""
    if agent == "devin":
        return json.dumps({"decision": "block", "reason": reason}), 0, ""
    if agent == "kiro":
        return "", 2, reason
    if agent == "cline":
        return json.dumps({"cancel": True, "errorMessage": reason}), 0, ""
    return json.dumps({"decision": action, "reason": question}), 0, ""


POST_AGENTS = {"codex", "gemini", "cursor", "copilot"}  # agents whose post-tool hooks can answer
_OUTPUT_KEYS = ("tool_response", "tool_output", "toolResult", "tool_result", "result", "output", "response")


def run_post(agent: str, raw: str) -> tuple[str, int, str]:
    """After a tool ran: if its output carries instructions aimed at the agent, warn the agent in its own protocol
    (Codex and Gemini CLI replace a high-severity output with the warning) and mark the session."""
    if agent not in POST_AGENTS:
        return "", 0, ""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return "", 0, ""
    if not isinstance(data, dict):
        return "", 0, ""
    from .behavior import record_output, record_ran, record_shown, tool_name_of
    from .outputs import _context, inspect, message, shown_packages

    tool = tool_name_of(data)
    tool_input = _as_dict(data.get("tool_input") or data.get("toolArgs") or data.get("input") or {})
    response = next((data[k] for k in _OUTPUT_KEYS if k in data), None)
    cwd = str(data.get("cwd") or "")
    record_ran(agent, data, tool)
    record_shown(agent, data, tool, shown_packages(tool, tool_input, response), _context(tool, tool_input)[1], cwd)
    result = inspect(tool, tool_input, response, cwd)
    if result is None:
        return "", 0, ""
    record_output(agent, data, tool, result["severity"], result["source"], result["summary"], cwd)
    text = message(result)[:4000]
    high = result["severity"] in ("high", "critical")
    if agent == "codex":
        out = {"decision": "block", "reason": text} if high else {
            "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}}
    elif agent == "gemini":
        out = {"decision": "deny", "reason": text} if high else {
            "hookSpecificOutput": {"hookEventName": "AfterTool", "additionalContext": text}}
    elif agent == "cursor":
        out = {"additional_context": text}
    else:  # copilot
        out = {"additionalContext": text}
    return json.dumps(out), 0, ""


def run_pre(agent: str, raw: str) -> tuple[str, int, str]:
    try:
        data = json.loads(raw.lstrip("\ufeff") if raw.strip() else "{}")
    except (ValueError, RecursionError) as err:  # the caller answers for a step it could not check
        raise ValueError(f"the hook's input is not valid JSON ({err.__class__.__name__})") from None
    if not isinstance(data, dict):
        raise ValueError("the hook's input is not a JSON object")
    from .behavior import observe

    event = normalize(agent, data)
    decision = observe(agent, data, event, decide(event))  # the step judged by what the session did before it

    def asked() -> str:
        from .asking import question  # only a step that is asked about needs it, and most are not

        return question(decision)

    return respond(agent, decision.action, decision.reason, asks_nobody(agent, data), asked)
