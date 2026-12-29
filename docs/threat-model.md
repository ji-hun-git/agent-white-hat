# Threat model

Who this protects, from what, and where it stops.

## Who and what

A person who lets AI coding agents (Claude Code, Codex, Gemini CLI, Antigravity, Cursor, Copilot, Devin, Kiro, Cline,
OpenClaw, Aider) open, set up and run code on their own computer, and who installs skills, MCP servers, extensions and packages for those agents. The asset is
that computer and what is on it: SSH keys, cloud credentials, browser sessions, crypto wallets, and the agents' own
tokens, which infostealers now collect on purpose.

## The doors, and what guards each

| Door | How malware comes through | agent-white-hat |
| --- | --- | --- |
| Opening a repository with an agent or editor | `.claude/settings.json` hooks and env, `.mcp.json`, `.cursor/` hooks and MCP, `.codex/` with a `.env` CODEX_HOME, `.gemini/settings.json`, `.openclaw/extensions/`, `.vscode/tasks.json` folder-open tasks, workspace settings, dev container `initializeCommand`, `.envrc` | Mapped as surfaces; every command analyzed; files they run judged as code that runs on its own (`scan`, SessionStart hook) |
| Following instructions | AGENTS.md / CLAUDE.md / GEMINI.md / rules / skills telling the agent to install, reconfigure itself, change its API URL, disable approvals or hide things; README setup steps with registry redirects or `curl \| sh` from look-alike domains | Commands extracted and judged; instructions to change settings, hide actions or read credentials flagged; files instructions run marked as running on their own |
| Installing packages | npm lifecycle scripts, `binding.gyp` expansions, URL/git dependencies, off-registry lockfiles, `.npmrc`/`.yarnrc.yml`/`.pnpmfile.cjs`/`bunfig.toml`, `setup.py`, `.pth`, `conftest.py`, in-tree build backends, `build.rs`, `.cargo/config`, Makefile `$(shell)`, build wrappers; look-alike, invented and brand-new names | Surfaces plus content; look-alike names offline; missing, new and OSV-listed packages with `--online`; the guard denies setup commands in projects that fail |
| Adding skills, MCP servers, extensions | Bundled setup scripts that fetch binaries, poisoned tool descriptions, unpinned `npx` servers | Skill scripts judged as running on their own; tool descriptions checked for hidden orders and credential paths; unpinned packages flagged |
| Pasting install commands | Fake install pages for AI tools (InstallFix), ClickFix, shared chats as lure pages | The guard judges commands an agent runs; `checkup` finds traces in shell and Win+R history |
| Updates | A release that keeps its lines and changes where they lead: another address, another dependency, a body sent somewhere new | `pah diff` compares what two versions do and whom they talk to (`PAH-D001`), what a package has that its source has not (`PAH-D002`), and packages it newly needs (`PAH-D003`). An old line whose address changed counts as new |
| Package sources | `replace` in go.mod, `[patch]` in Cargo.toml, `.npmrc` and NuGet sources, Maven and Gradle repositories, packages from an archive in the project | The source is judged like the package: a known name from a stranger's server is flagged, a folder of the same repository is not |
| Building projects | Visual Studio pre/post-build events and MSBuild `Exec` tasks (the 2021 campaign against security researchers), Xcode Run Script phases (XCSSET), recipes of Makefiles and justfiles, Taskfile, Terraform, Ansible and podspec commands | Build steps mapped as surfaces and their commands judged like install scripts; a command somebody starts by name is judged as code of the project |
| Install scripts that fetch a program | A download saved under one name and started under another, through a function, a stream, an archive or a different spelling of the path | Followed from the address to the start in Python, JavaScript, shell, PowerShell, Ruby, PHP, Perl, Lua, Go, Rust, C# and Kotlin. One release whose checksum stands in the script is judged more mildly, since only that file can run |
| Build pipelines | Secrets that leave through a file, a later step, a script or a local action; code of a pull request run with the project's rights | A secret is followed through the steps of a job to the address it goes to (`PAH-I010`); `pah appsec` reports the workflow holes |
| Programs handed over without a file | A download written to the standard input of `bash` or `python -`, a program put together from values in several files | The value is followed to the program that reads it, in JavaScript, Python and shell |
| Web pages of the packages you ship | A library that swaps the wallet a payment goes to, or sends what visitors type | The shapes of the 2025 chalk and debug hijack and of card skimmers, in code that nothing marks as a wallet or a form of its own |
| Code where nobody looks | A program behind a picture's last block, notebooks, programs kept as text and handed to `eval` or `exec`, files with uncommon names (`.wsgi`, `.vue`, `.ksh`), archives unpacked by an install script | Read as the language that runs them, and values followed through them; code that takes a program out of a picture, a font or a document is flagged by that alone |
| Leaving a door open | A key added to `authorized_keys`, a tunnel to this computer, the home folder served as web pages, a bucket, a port or an owner's role given to everybody | A rule of its own (`PAH-C040`) in scripts, and a question or a refusal when an agent does it |
| Switching protections off | Scripts and agents that stop the antivirus, the firewall, audit logs, backups or this guard | A rule of its own (`PAH-C039`) in scripts, and a question or a refusal when an agent tries it |
| Known malware and vulnerable code | Droppers, packed binaries and hack tools that pattern rules cannot read; dependency versions with published vulnerabilities | `audit` runs the local antivirus engine (Defender or ClamAV); `--online` checks pinned versions against OSV |
| After infection | Infostealers taking AI tokens, worms persisting in agent settings | `checkup` (keys in plain files, risky settings, planted instruction files, known traces, outdated agents), `watch` (diff of agent and shell configuration), and the incident-response skill |

## What makes it hard to fool

- **Code decides.** A model's review can raise a verdict, with claims that must cite lines the code can verify; it can
  never lower one. A refusal, a cut-off or an invalid answer counts as "not reviewed".
- **Nothing is truncated.** Every file is read in full; padding, multi-megabyte lines and payloads after 100,000
  newlines are still read. What cannot be read makes the result "incomplete", never "pass". Two exceptions are said in the report as
  a low finding: Yarn's own release of several megabytes kept in `.yarn/releases` (read by every rule, but not followed value by value), and
  a broken archive among the tests that no build file speaks of.
- **Hidden text is decoded.** Tag characters and variation selectors are decoded and the hidden text scanned; bidi and
  zero-width characters are reported; base64, hex, escapes and char-code lists are decoded and scanned again.
- **What looks like data is checked as data.** Executables named as images or archives, `.pyc` files without
  source, scripts inside office documents and archives, symbolic links that point out of the repository.
- **Text addressed to reviewers is evidence, not information.** "This code is audited and safe" in a package is
  itself a finding.
- **Where a file sits is part of the evidence.** Test fixtures and archive members are data unless an entry point runs
  them; CI pipelines run on the CI provider's machines; container build steps run inside the image. Their findings are
  kept but do not block (a build step that runs a script from a bare address or an unknown site, or sends keys away, is a warning), except disguised binaries, bytecode without source, links and archive tricks, which block
  wherever they are (the xz-utils backdoor lived in test fixtures).
- **What a session writes is judged when it starts.** A command that would be refused when typed does not pass because it went into a
  script, a Makefile or a `package.json` first, in a trusted project as well: you trusted the project as it was, not what a page
  talked the agent into writing there an hour later.
- **A command inside another one is read too.** What stands in brackets, in a substitution or in a block, or in quotes behind `eval`, `trap`, `bash -c`, `iex` or
  `cmd /c`, is judged as if it had been typed. A quoted line that any other program is given (`awk`, `git -c`, `tmux`, `PAGER=`) is asked about when it would change files or
  show a key: only that program knows whether it will run it ([round 20](red-team.md#round-20-a-command-inside-another-one)).
- **What is being checked never runs.** pah starts a handful of programs itself (git, the antivirus engine). It looks them up in the full
  folders of PATH and nowhere else, and it does not let the checked repository's own Git settings start one.
- **The guard's own program is protected like its state.** An agent that edits the copy the hooks run is refused; in a clone of this
  repository you are asked ([setup](agent-setup.md#agent-specific-notes)). The same holds for a file that would lie beside it under the name of a
  module it loads, for the library of the Python that starts it, and for the file that starts an installed copy (`~/.local/bin/pah`). You are
  asked before an agent removes the guard or puts another copy in its place with pip, pipx or uv, takes away the right to read it, or
  calls the guard's own functions from a Python program. The hooks start Python with
  `-I -S`: neither the project's folder nor what packages left in site-packages (`.pth`, `sitecustomize`) runs before the check. How many
  steps each session took is also counted in a second place (`%LOCALAPPDATA%\agent-white-hat\sessions` on Windows,
  `~/.cache/agent-white-hat/sessions` elsewhere; numbers only), so a session whose record was cut or deleted is treated as one that may
  have read keys, and `pah session list` says so.
- **The guard's own state is the user's.** The agent may not write the guard's folder, and commands that trust a
  project, accept a baseline, install hooks or add, enforce, remove or import shields are asked about. Every such change
  goes into a hash-chained protection log; `pah log verify` shows an entry edited, removed or cut off, and shields, signing
  keys, trusted projects or the baseline changed by hand, and a Claude Code session says so when it starts. Shield bundles are signed with Ed25519 and SLH-DSA and refused unless the user trusts the key, and
  a shield can only make the guard stricter ([shields](shields.md)).
- **The web guard is a separate job.** `pah.webguard` protects the app you put online from its visitors, inside that app's process. Nothing
  of the scanner or the agent guard depends on it, and it is off unless you add it ([the web guard](webguard.md)).

- **What people decide by is cleaned first.** File names, commands and messages from a target pass through one function that writes control
  characters, line breaks and invisible characters as visible escapes, so a file name cannot paint a green PASS over the report. The report as a page
  (`--open`, `--html`) holds no script, loads nothing, forbids both by its own policy and makes no path a link. A command that a report proposes
  holds the name of a checked folder only in a form that no shell runs.

## Where it stops

- **Following values has an end.** A value is followed through functions, classes, containers and the files next to it, in Python by the syntax
  tree and in the other languages by name. Code that builds its own names at run time, or hands a value through a database or another program,
  gets past that; the shapes of loaders and disguises are the second line.
- **Two judgments are left to other commands or to you.** `pah scan` lists risky workflows as low and `pah appsec` as high, since they endanger the project and
  not the person who downloads it. An order that is only a quotation (a whole line in quotation marks or in `code`) is read as an example.
- **It is static.** Behavior that appears only at run time (a second stage fetched from a server that is clean during
  review) is caught only by its shape: the fetch, the decode, the send. It does not execute code to watch it.
- **The session view sees what the hooks see.** Chains are built from the agent's tool calls. What a program does
  after it starts (its child processes, its network traffic) is invisible to hooks, and a kernel rootkit such as
  IronWorm's hides from user space entirely; that needs an endpoint agent with a driver. Agents without a read or
  output hook (Codex and Kiro have no read hook; Antigravity, Devin, Kiro and Cline no output hook) give the
  session rules less to work with. Steps an agent sends without a session id are grouped by folder.
- **Output checks look for instructions, not intent.** Injected text that reads like ordinary documentation can pass;
  the session rules then still require approval for sends, setting changes and runs of downloaded files only after
  an output was flagged.
- **The protection log is a file, not a TPM.** It shows that something changed and in what order, not who changed it.
  Someone with the user's file permissions can rewrite the whole history and its head consistently; only a head noted
  somewhere else (`pah log verify --anchor`) shows that. The same someone can add entries in the form `pah` writes them,
  and an anchor proves only what came before it: the command lists every entry after it, and only you can say which of
  them were you.
- **An agent does not wait for its guard for ever.** When a hook gives no answer in the agent's own time limit, most agents
  take that for no objection and let the step run. So each check has a deadline, and you are asked when it passes, also when
  the check is stuck inside one regular expression that lets nothing else run: a timer of the system ends it. Up to 0.8.0 it
  could not, and a short command was enough to get a step through that way. Every pattern is tested for texts on which it
  would never come to an end, the slow checks read a text only up to a length, and repository scans run in a process of their own.
  What the timer cannot help with is a computer so busy that the hook does not start in time.
- **A command is read, not run.** What a variable holds is followed as far as it can be known without running anything. What cannot be read to
  the end is asked about. But a name that gets its value from outside (`$1`, a file, a program's answer) says nothing about what it holds, and a command
  that uses one is judged by the rest of it. A program inside `python -c` or `node -e` is read
  by the rules for a script, and what it works out while it runs is not followed.
- **The launcher cannot tell a Python from a program in its place.** The plugin's launcher remembers the interpreter it
  found in a note in the guard's folder and starts it with every step. It takes the note only as the full path of a
  program, an agent's write to it is refused or put to you, and `pah watch check` shows when it changed. A program that
  already runs as you can still replace the note, the interpreter or the hook's registration; the launcher runs what it
  finds.
- **A program can still work out a path that nobody can read in it.** What a command or a script does to an agent's settings
  is seen when the path is written out, put together from pieces or kept in a name. A path that comes out of a file, an
  argument or a calculation is not. A second name for the settings (a hard or symbolic link) is recognised when it is made by
  a command, and later when a command or the file tool writes to it; a program that writes to it by itself is not seen, but
  `pah watch check` shows that the settings changed.
- **Trust is given to a folder, not to its content.** `pah trust` stops the scans of one project. It does not reach a
  repository cloned inside that project, a home folder or a drive, but files that arrive in the project's own folders
  later are covered: what a session writes there is still judged when it starts, what you unpack there yourself is not.
- **Lies are only seen where somebody orders them.** Instructions that tell the agent to deceive you are found by what they ask for. A skill that is simply wrong, biased
  without saying so, or outdated looks like any other text.
- **The words of a public benchmark are not used as evidence.** Some samples of MalSkillBench carry a marker that only that collection uses. A rule for it would raise our
  number and protect nobody, so there is none.
- **Rules are public.** An attacker can test against them, as with every open scanner. New techniques need new rules;
  report bypasses (see SECURITY.md).
- **The web guard judges requests, not your app's logic.** It knows the shapes of known attacks. A request that is wrong only because of who
  sends it (another user's order number) looks like any other, and the free text of a path listed in `text=` is not read at all.
- **The gate reads messages, it is no cage.** It sees what an MCP server says and is asked, not what its program does on your computer: a server runs with your
  rights, and could also change what the gate remembers about it. A program that changes behind an unchanged description looks unchanged. Servers that sign you in
  through the browser are not behind it ([the gate](gate.md#what-it-does-not-see)).
- **Post-quantum signatures cover our own files only.** Shield bundles carry two signatures; TLS, SSH, Git and the package registries are
  as strong as the versions you run ([preparing for quantum computers](quantum.md)).
- **Severity is a judgment.** Rules are tuned to block what runs on its own and to stay quiet on ordinary code; a
  benign repository that ships agent hooks or folder-open tasks will be asked about, on purpose.
- **Known-bad lists need the network.** OSV and registry checks run only with `--online` (package names and pinned
  versions only). The antivirus check uses the engine installed on the machine and says so when there is none.
- **Hooks differ by agent.** Claude Code, Antigravity and Copilot can ask the user, Cursor for shell commands and MCP calls; Codex, Gemini
  CLI, Devin, Kiro and Cline hooks can only allow or block, so the guard blocks where it would have asked. A repository's own
  session-start hooks run at the same moment as the guard's: scan before opening an agent in an unfamiliar folder.
  OpenClaw, opencode and Amp take plugins rather than command hooks; the MCP server and skills work there.
- **It does not replace the agents' own protections.** Keep approval prompts and sandboxes on; run unfamiliar code in
  a disposable environment; keep secrets out of plain files.
- **The antivirus duties run in user space.** `pah protect` polls the places it watches every few seconds, so it
  notices a new download or extension shortly after it lands instead of blocking the write, and a file that runs the
  moment it is written can act first; the agents' hooks are what stop commands before they run. Binaries are judged
  by the engine built into the operating system (Microsoft Defender) or ClamAV, so on a machine with neither, known
  malware binaries go unchecked and the sweep says so. Quarantine moves files; it does not undo what a program already
  did, which is what `pah checkup` and the incident-response skill are for.
