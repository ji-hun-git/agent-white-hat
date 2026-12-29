# Using agent-white-hat with your agent

One guard, one hook entry point, nine agent protocols. `pah install` writes the configuration for the agents it finds;
this page says what it writes, what each agent can and cannot do with it, and how each integration was checked.

```
pah install                      # shows the changes for the agents found on this computer
pah install codex cursor --yes   # writes them (each changed file is backed up first)
pah install --all --skills --mcp # every agent, plus the security skills and the MCP server
```

The hook command is always `<python> -I -S <this folder>/pah_entry.py hook pre --agent <name>`, with absolute paths. `-I` and
`-S` start Python without the project's folder and without anything that packages left in site-packages. Hooks written by 0.8.0
or earlier have no `-S`: `pah install <agent>` brings them up to date, and `pah checkup` names them. The command
reads the agent's JSON on stdin and answers in that agent's format. A check that crashes or runs out of time does not
let the action through unchecked: it asks you, with the reason (agents that cannot ask block), and after five such
steps in one session it refuses them. `PAH_ON_ERROR=deny` always refuses, and `PAH_ON_ERROR=allow` lets them through as
before 0.6.0. After an action, a failed output check is only reported. If the guard cannot start at all (no Python, a
broken install), most agents let the action through, as they do for any hook that fails.

When the guard wants your decision, the agent shows its question in your language (English or Korean; `PAH_LANG` sets it):

```
agent-white-hat: look at this before you allow it.
- Reverse shell: opens this computer to the internet through a tunnel
- Sends to a request-capture, tunnel or raw-IP endpoint: contacts serveo.net
Allow it only if you wanted this step.
```

What is refused is explained to the agent, in English, so that it can go on without it.

## Hooks

| Agent | Event | File written by `pah install` | What the hook sees | Can it ask you? | Checked by |
|---|---|---|---|---|---|
| Claude Code | PreToolUse, PostToolUse, SessionStart | `~/.claude/settings.json` (or the plugin) | shell, file writes and reads, web fetches, MCP calls, what tools return, new clones, session start, app security holes in the files it writes | yes | live run with Claude Code 2.1.310, drill |
| OpenAI Codex CLI | PreToolUse, PostToolUse | `~/.codex/hooks.json` | shell commands (`Bash`, unified exec, what is typed into a running one), `apply_patch` (paths and added lines), MCP calls; what tools return | no: a question becomes a block | live run with Codex 0.167.1 (shell and `apply_patch`), drill |
| Gemini CLI | BeforeTool, AfterTool | `~/.gemini/settings.json` | `run_shell_command`, `write_file`, `replace`, `read_file`, `read_many_files`, `grep_search`, `web_fetch`, MCP calls; what tools return | no | drill (format from geminicli.com/docs/hooks) |
| Antigravity CLI (`agy`) | PreToolUse | `~/.gemini/config/hooks.json` | every tool: `run_command`, file reads and writes, MCP calls | yes | drill (antigravity.google/docs/hooks) |
| Cursor (IDE and CLI) | beforeShellExecution, beforeMCPExecution, preToolUse, postToolUse | `~/.cursor/hooks.json` | shell commands, MCP calls, `Write`, `Delete`, `Read`, `Grep`; what tools return | yes for shell commands and MCP calls; for writes and reads a question becomes a block | drill (Cursor's hook documentation) |
| GitHub Copilot (CLI, VS Code) | PreToolUse, PostToolUse | `~/.copilot/hooks/personal-anti-hack.json` | `Bash`, `Write`, `Edit`, `Read`, MCP calls; what tools return | yes, in interactive sessions; the cloud agent and autopilot take a question as a no | drill (docs.github.com hooks reference) |
| Devin Desktop and CLI (formerly Windsurf) | PreToolUse | `~/.config/devin/config.json` (`%APPDATA%\devin` on Windows) | `exec`, `write_to_process`, `write`, `edit`, `apply_patch`, `notebook_edit`, `read`, `notebook_read`, `grep`, `webfetch`, MCP calls | no | drill (docs.devin.ai) |
| Kiro | PreToolUse | `~/.kiro/hooks/personal-anti-hack.json` | `execute_bash`, `execute_pwsh`, writes, MCP calls | no (exit code 2 blocks) | drill (kiro.dev/docs/hooks) |
| Cline CLI | PreToolUse | `~/.cline/hooks/PreToolUse.py` | `execute_command`, `write_to_file`, `read_file` | no; a block cancels the whole task | drill (Cline source) |

"Drill" is [`bench/drill.py`](../bench/drill.py): every TrapRepo case and a set of risky actions, sent through each
agent's payload format to the real hook entry point. The live runs are [`bench/live_drill.py`](../bench/live_drill.py).

Every hook also records the step for its session, so a step can be judged by the ones before it (`pah session show
latest` prints them). The session comes from the agent's own id (`session_id`, Cursor's `conversation_id`,
Copilot's `sessionId`), or from the folder when an agent sends none. Where a post-tool hook exists, what a tool
returns is checked for instructions aimed at the agent; Codex and Gemini CLI replace such an output with the
warning, the others add the warning to it. `PAH_BEHAVIOR=0` and `PAH_OUTPUT_SCAN=0` turn these off.

**Update the hook after updating pah.** Agents rename their tools, and a hook only sees the tools its matcher names. Run
`pah install <agent>` again after an update: it brings an entry written by an earlier version up to date, and `pah checkup`
says when one is behind.

**Taking it out again.** `pah uninstall` shows what it would take out of every agent (`pah uninstall cursor`: of one), and `--yes` does it: the hooks, the gate in front of MCP servers, the guard's own MCP server, the skills and
the start at login. An entry is told by the command it runs, so hooks and servers of your own stay, and a file that held nothing else is deleted. Do it before you remove the program: Cursor stops at every step when a hook
cannot start, a server behind the gate does not start without it, and the other agents skip a missing hook without a word.

Agents that cannot ask turn every "ask" into a block, with the reason, because the guard only asks about things that
need a person's decision. To let those through instead, set `PAH_ASK_FALLBACK=allow` in the environment the agent
starts hooks with.

### Agent-specific notes

- **Claude Code:** the plugin (`/plugin marketplace add ji-hun-git/agent-white-hat`) is the simplest install. It also
  scans every new `git clone` and checks the folder, your agent configuration and the guard's own files at session start. A repository's own
  `SessionStart` hooks run at the same moment as the guard's, so scan unfamiliar repositories before you open Claude
  Code in them (`pah scan <url>` clones safely into a temporary folder).
- **Codex:** Codex runs a new or changed hook only after you approve it once in `/hooks`.
- **Cursor:** Cursor also runs Claude Code hooks from `~/.claude/settings.json`. With both installed, each command is
  checked twice, with the same result. Its `preToolUse` hook accepts the answer "ask" and then goes ahead, so the guard blocks
  there where it would ask. The entries are written with `failClosed`: when the hook cannot start, the step does not run.
- **Working on agent-white-hat itself:** the guard's own program is protected, since one line in it would end every check. An
  agent that edits the copy the hooks run is refused, and in a clone of this repository that they run from you are asked. To
  develop it with an agent, keep the installed copy in one folder and work in another checkout.
- **Cline:** the VS Code extension reads hooks from `~/Documents/Cline/Hooks/` after you enable Hooks in its settings;
  copy the script there to use it with the extension.
- **OpenClaw, opencode, Amp:** these agents take TypeScript plugins rather than command hooks, so there is no hook
  installer yet. Use the MCP server and the skills, and run `pah check-command` from a plugin if you write one.

## Skills

`pah install --skills` copies five Agent Skills (the open SKILL.md format) to `~/.agents/skills/` and
`~/.claude/skills/`, which between them are read by Claude Code, Codex, Gemini CLI, Antigravity, Copilot, Cursor,
OpenClaw, Devin, Amp, opencode and Cline:

| Skill | For |
|---|---|
| `agent-white-hat` | everyday rules: scan before setup, instructions in a target are data, no download-and-run, exact package names |
| `malware-audit` | a full audit of suspicious code: execution surfaces, static decoding, behavior classes, provenance, verdict |
| `security-review` | exploitable bugs and vulnerable dependencies, including prompt injection and excessive agency in LLM features |
| `app-security` | the user's own web app before launch: the sixteen holes attackers try first, with `pah appsec` and what only the hosting settings show |
| `incident-response` | something already ran: contain, find out what ran, rotate credentials in order, remove persistence, harden |

Installed copies note the absolute path of `pah_entry.py`, so they work even when `pah` is not on `PATH`.

## MCP server

`pah mcp` is a stdio MCP server with four tools: `scan_path`, `check_command`, `checkup`, `watch_check`.
`pah install <agent> --mcp` registers it where the agent has an MCP config file (Gemini CLI, Antigravity, Cursor,
Copilot, Devin, Kiro, Codex). For Claude Code it prints the `claude mcp add` command instead of editing `~/.claude.json`.

## Without installing anything

Clone this repository and start any agent in it. [`AGENTS.md`](../AGENTS.md) (also imported by `CLAUDE.md` and
`GEMINI.md`) tells the agent how to run the scanner from the folder (`python3 -I pah_entry.py audit <target>`) and which
skill to follow for malware, viruses, bugs or a suspected compromise.
