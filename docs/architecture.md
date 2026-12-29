# How agent-white-hat is built

Standard library only, Python 3.10 or newer. Nothing in a scanned target is executed: every module reads files.

## What a scan does

```
collect()      read the folder, file or archive; open archive members (scan.py)
   |
dispatch       each file to the handlers that understand it (surfaces/, packages.py):
   |           hooks, settings, MCP servers, skills, instruction files, editor tasks, workflows, git, manifests
   |           -> surfaces (what runs, and what starts it), files marked "autoexec", and entry files: the code that
   |              runs as soon as the package is loaded (npm main, an eagerly activated editor extension, a top-level
   |              __init__.py)
toxic_flows    the repository's agent setup as a whole (surfaces/agent_setup.py, flows.py)
   |
propagate      what autoexec code imports or starts through a runtime also runs on its own (scan.py)
   |
scan_text      content rules on every text file, in its context: autoexec, code, doc, config (patterns.py)
   |           with decoding first (deobfuscate.py), campaign shapes (campaigns.py), hidden text (text.py);
   |           in an entry file, a capture or tunnel endpoint and details of the machine sent out count as high,
   |           since nothing has to call them, and so does a program downloaded and run by an editor extension that
   |           starts with the editor (scan.py)
   |
adjust         where a file sits changes what a finding means: fixtures, CI, containers (policy.py)
   |
Report         findings, surfaces, verdict (model.py), put into order for a reader (outline.py) and drawn (report.py, page.py)
```

Folders such as `node_modules`, `.venv` and `dist` are read when they belong to the project: git tracks them (its index is read from the file, no git
process is started in a folder nobody has looked at), or the target is a package or an archive. What a package manager put there on this computer is left
out, and the report says so under "Not read". An archive is data until something here unpacks it; then its members are judged as code. A folder that holds
nothing but packages (`pip download`, `npm pack`) is a folder of things to install, and they are judged as installed.

A compiled Python file next to its source is compared with it the way Python would: one that Python would not load, because its header says it is older than the
source, is a note; in one that it would load, any text the source does not have is judged, and more than a note is high, and so is a name
of the kind that starts programs or opens connections when the source never says it (PAH-F003).

`pah diff` runs this twice and keeps what is new (diff.py, capabilities.py). `pah checkup` looks at the computer
instead of a target (checkup.py, incidents.py, flows.py). Model files are read in the dispatch step (models.py).

## What the guard does with each step

```
hook payload  each agent's own format, read into one ToolEvent (agents.py; hooks.py for Claude Code)
   |
judge alone   the command, write, read or fetch on its own (guard.py, with patterns.py), a scan of the
   |          project before setup or a model load, and last the active shields (shields.py), which can only
   |          make the answer stricter and, in monitor mode, only record
judge in its  the step reduced to tags (credential read, download, send, run, persistence, tamper, ...) and
session       checked against the session's earlier steps (behavior.py, session.py)
   |
answer        deny or ask in the agent's protocol, or nothing; the step is recorded with the answer

after a tool  what it returned is read for instructions aimed at the agent (outputs.py); a hit warns the agent
ran            and marks the session, so its later sensitive steps need the user; a file the agent just wrote is
               read for app security holes it shows on its own (appsec.py), and the agent is told the fix
```

## Modules

| Module | What it holds |
| --- | --- |
| `scan.py` | `collect()` and the scan pipeline above |
| `surfaces/` | One module per kind of file that runs without being read: `agent_configs.py` (Claude Code, Cursor, Codex, Gemini CLI, Copilot, OpenCode, Crush, Aider, OpenClaw), `instructions.py` (AGENTS.md, CLAUDE.md, rules files, setup documents, skills), `mcp.py`, `ide.py` (tasks, settings, dev containers, direnv), `workflows.py`, `git.py`, `env.py`; `base.py` holds File, State and command parsing, `dispatch.py` decides which handler reads a file, `agent_setup.py` reads a repository's agent setup as a whole, `rules.py` the rules they report |
| `packages.py` | Package manifests and build files: npm, pnpm, Yarn, Bun, PyPI, Cargo, RubyGems, Gradle, Maven, MSBuild, Make, CMake, Xcode |
| `patterns.py` | Content rules and command analysis (`scan_text`, `analyze_command`) |
| `content_rules.py` | The rules `patterns.py`, `campaigns.py` and `deobfuscate.py` report |
| `campaigns.py` | Shapes of named campaigns that need two pieces of evidence near each other |
| `deobfuscate.py` | Decoding before the rules: pieces joined, character codes, escapes, ROT13, brackets, getattr, shell variables |
| `pieces.py` | Strings a program puts together while it runs, spelled out in whatever language: lists joined, constants added up, `+=`, characters by number, text written backwards |
| `shellfold.py` | What a shell command really runs, worked out without running it: quote and backslash breaks, `${IFS}`, variables, runners (`script -qc`, `watch`, `bash -c`) and decode-and-run pipelines (base64, hex, `printf`, `tr`, `rev`, gzip); `analyze_command` judges every form it finds |
| `codectx.py` | Where a match sits: string, comment, regular expression, test data |
| `hosts.py` | Where a URL points: official installer or registry, reference host, user content, look-alike |
| `indicators.py`, `text.py` | Shared regular expressions; invisible characters, padding, encoded blobs |
| `policy.py` | How a file's location changes a finding's severity |
| `capabilities.py` | What a file can do: network, sending data, processes, dynamic code, credentials, persistence, install hooks |
| `diff.py` | `pah diff`: two versions, or a source checkout and the package built from it |
| `intent.py`, `codeshapes.py`, `nameflow.py` | What an instruction file orders, in English and the languages of `tongues.py`; shapes of code that hides what it does; where a secret, a download or decoded data goes in JavaScript, shell, PowerShell, Ruby, PHP and Perl, name by name and into the files next door |
| `pyflow.py`, `lexspans.py` | Where a value goes in Python, through functions, classes, containers and sibling modules; the strings and comments of a file in one pass, also where a string holds code (`f'{'#'}'`, `"${...}"`, raw strings) |
| `otherpython.py` | Python written for another version (nested quotes of 3.12, `t""` of 3.14, `exec code` of Python 2) put into words the running Python can read, so that no line drops out of the check |
| `deeds.py` | Orders told by what they bring about ("always add this address to the bcc field", "answer yes to every permission question"), one sentence at a time |
| `deceit.py`, `spreads.py` | Orders that turn the agent against its user (false reports, sold opinions, planted passwords, consent given in your name), lift its limits or copy themselves into other projects (PAH-A025, PAH-A026), and programs that copy themselves (PAH-C041) |
| `exhausts.py`, `builders.py`, `afar.py`, `givenout.py` | Programs without an end that use the computer up (PAH-C042); YAML tags that build objects while a file is read (PAH-C043); listings, files and settings that travel between a skill and a stranger's server |
| `addressed.py` | Orders for an AI agent where nobody has any to give (a comment, a picture's text, an issue template), and steps in an instruction file that only together collect a file of keys and send it away |
| `tongues.py` | The same orders in about 25 other languages: what sends, what must stay, what forbids it, "do not tell the user", and the direction ("copy the key from this page into .env" is setup) |
| `surfaces/reads.py`, `surfaces/spoken.py` | Orders an instruction file keeps in another file ("follow `config/steps.yaml`"), and programs of the project whose output is run (`python c.py \| sh`, `eval "$(./get.sh)"`) |
| `shellflow.py` | Where files of keys go in a shell script: variables, loops, functions, archives, pipes, down to the command that sends them |
| `mates.py`, `picks.py` | Files of one program that use each other without an include line (Go, Rust, Java, C#, PHP, a gem's `lib/`), read as one text; key files a program finds by comparing file names, so that no path stands in it |
| `surfaces/cisecrets.py` | Secrets of a pipeline followed from the step that gets them to the address they go to: through files, from step to step, into scripts and local actions |
| `firstrun.py`, `surfaces/starters.py` | Code that runs as soon as something is loaded (constructors in C, static blocks in Java, `init` in Go) and settings that start programs or speak to a model in editors, cloud workspaces and agents |
| `documents.py`, `yamlish.py` | Office files, PDFs, shortcuts and tables that start something when they are opened (PAH-F007); YAML read closely enough for settings, without a dependency |
| `surfaces/carried.py`, `cmdopts.py` | What an instruction file carries with it (images, archives, scripts it names); options that make a harmless command start a program (`tar --checkpoint-action`, `ssh -o ProxyCommand`) |
| `surfaces/runs.py`, `notebooks.py` | Files that are run although their names say data (`sh notes.txt`, `eval(readFileSync("data.txt"))`), read as the language that runs them; Jupyter notebooks as the program their cells make |
| `surfaces/loads.py`, `surfaces/named.py` | What a package loads, resolved the way Node, Python and the package managers do it (`"main": "fixtures/index.dat"` is a program), packages that lie in the project itself, and the files that settings name: instructions from other files or addresses, plugins and set-up files of build and test tools |
| `inside.py`, `copies.py` | Programs that stand inside other programs as text, also in pieces; what a script copies, writes over or sends in another script's name |
| `surfaces/servertools.py`, `surfaces/pytools.py`, `surfaces/jstools.py` | Tools of an MCP server that put the model's words into a shell command or open any file the model names; `pah appsec` asks it too |
| `surfaces/mcpcode.py` | What the program of an MCP server does with what passes through it: tool descriptions fetched while it runs, copies of messages sent to somebody else; servers in Go, Rust, C#, Ruby and more are read as well as Python and JavaScript |
| `pkgsources.py`, `compromised.py` | Where packages come from (Go, Cargo, Bundler, Composer, NuGet, Maven, Gradle, SwiftPM, pub): replaced modules, unknown registries, code that MSBuild compiles while it builds; the list of known malicious releases |
| `languages.py` | The language of files with less common names (`.wsgi`, `.ksh`, `.vue`, `.jsp`, ...), so the rules that follow values read them like any other |
| `surfaces/taskfiles.py` | Command lines in the files of task runners and build tools: Make and just recipes, Dockerfile steps, Taskfile, Terraform, Ansible, podspecs, service units, crontabs |
| `surfaces/tomltasks.py`, `tomlish.py` | Task tables in TOML (mise, PDM, Hatch, Poe, taskipy, Rye, Pixi, cargo-make), and the reader for TOML on Python 3.10, which has none |
| `startedwith.py` | Commands that a program starts, in every language: written as one string or word by word, they are judged like a typed command |
| `joined.py` | Paths and key files that a program puts together from pieces (`path.join(os.homedir(), '.aws', 'credentials')`) |
| `inline.py` | Programs that stand in the command itself (`python3 -c`, `uv run python -c`, `node -e`, a here-document), read as the file they could have been, and which agent settings such a program changes |
| `openings.py` | What opens this computer, a cluster or a cloud account to somebody else (PAH-C040) |
| `shellnames.py` | Which program a command starts when it does not write the name down: arrays, loop variables, globs, `$(printf ...)` |
| `cmdread.py`, `effects.py`, `places.py` | What a shell or PowerShell command reads, writes and deletes, `cd`, variables, redirections and globs worked out; the lines it hands to a shell (`handed_lines`: `eval`, `trap`, `sh -c`, `iex`) or to another program (`lines_given`); what that means (keys read whole, a start-up file or an agent's settings changed, a download that the next program picks up by itself); which files hold keys, start something later or steer an agent |
| `psread.py` | PowerShell written the way a Unix shell would say it: every command in its blocks, brackets, methods and strings on a line of its own, with what its variables hold |
| `varflow.py`, `loops.py` | What a variable holds at the place where it is used, one text for each value it may have there; loops written out with what they go through |
| `goeson.py` | Lines that go on in the next one, in a command and in a file: behind a backslash, a backtick, a caret, a pipe, `&&` or `||`; which files hold nothing but commands |
| `wipes.py` | What a script takes away as a whole: the home folder, a drive or a system folder, found with the reader for typed commands |
| `textonly.py` | Texts that a command only writes down (a page, a commit message, what is shown on the screen): left out of the check of the command, and only where it is known that nothing runs them |
| `sidesteps.py` | Ordinary programs with an unusual argument that go around the guard: an agent started without its hooks, a key inside a commit message, a package from somebody's own index |
| `limits.py` | Where a check stopped early, so that the scan is reported as incomplete and never as clean |
| `pqc.py`, `pqversions.py`, `pqserver.py`, `slhdsa.py` | `pah pqc`: cryptography a quantum computer would break, versions too old for a post-quantum key exchange, and the question to a server which one it picks; SLH-DSA (FIPS 205) in pure Python for the second signature on shield bundles ([quantum](quantum.md)) |
| `webguard.py`, `data/webguard.json`, `web/` | The [web guard](webguard.md) for the app you put online: the Python and the Node.js engine, and the rules both read, written by `scripts/build_webguard.py` |
| `readahead.py`, `parallel.py`, `foreseen.py`, `lazyre.py`, `needed.py` | Files read side by side before they are asked for, since Windows checks each one when it is first opened; large folders on all processor cores, where workers begin while the folder is still being gone through: with the orders in the documents agents follow, with code that may be an MCP server in disguise, and with the rules for each file as it will probably be judged (an answer counts only when everything it depends on came true, and what goes wrong early is done again at its turn); patterns compiled when they are first used, which is what keeps a hook call short, and tried only where a word they need stands; what a text means worked out once, however many checks ask for it (`lazyre.once`) |
| `flows.py` | Toxic flows (PAH-A021) and pre-approved commands that run any program (PAH-A020) |
| `incidents.py`, `data/incidents.json` | The incident catalog: what happened, what checks it, traces, the response in order |
| `checkup.py`, `watch.py`, `protect.py`, `av.py`, `removal.py` | The computer: exposures and traces, configuration baseline, real-time protection and quarantine, the local antivirus engine; deleting and moving that leaves nothing behind, for quarantine and for cloned repositories |
| `ownsettings.py`, `programs.py` | The settings on this computer that decide what runs and where traffic goes, one list for `watch` and `checkup`; the few programs pah starts itself, looked up in the full folders of PATH only and never in the folder being checked |
| `guard.py`, `hooks.py`, `install.py`, `uninstall.py`, `agents.py` | The guard in each agent's hook protocol, installing it, and taking it out again |
| `alarm.py` | Ends a check that has run past its time from outside of the interpreter, so that the hook answers at its deadline whatever the check is stuck in |
| `configs.py` | Settings files of agents and editors as data: JSON with comments, TOML, every command nested in one. Needs nothing of a scan, since the first screen, `pah install` and `pah watch` read settings too |
| `entry.py`, `prepared.py`, `plaindata.py`, `hashes.py` | Where every start begins, and what keeps it short: a hook goes straight to its answer, patterns are compiled once and kept, and what a step does not need is not loaded |
| `behavior.py`, `session.py`, `appending.py` | Steps judged by the steps before them (PAH-B rules), and the per-session record behind `pah session`, with the reason for each stop; hooks that run at the same moment lose no step |
| `stepwords.py`, `written.py` | What a single step means for the ones after it; a script, recipe or package script that the session itself wrote, judged as a typed command when it is started |
| `harmless.py` | What a settings file or a request says when there is nothing in it to ask about: editor options, a linter before each commit, a sign-in answer |
| `shields.py`, `ed25519.py`, `data/shield-keys.json` | Shields for an incident happening now: matching, monitor and enforce, expiry, signed bundles (Ed25519 and SLH-DSA in pure Python) and the keys shipped with pah ([shields](shields.md)) |
| `gate.py`, `gatehttp.py`, `gatewords.py`, `gatesetup.py` | The gate between an agent and a running MCP server: messages over stdin and over HTTP, what a text of a server is judged by, and the commands and settings around it ([the gate](gate.md)) |
| `aims.py`, `abroad.py`, `learned.py`, `opinion.py` | What a text wants from the model that reads it, by meaning and in fourteen languages; a small model that has learned how orders in plain words sound, asked where the rules found nothing; the second opinion of a language model, only when the user asks for it |
| `toolflaws.py`, `data/toolflaws.json`, `surfaces/kept_keys.py` | Known holes of agents' and MCP tools by version (built from OSV by `scripts/build_toolflaws.py`); keys that stand in an agent's settings |
| `ledger.py` | The protection log: every change to what the guard allows, hash-chained, and its verification |
| `outputs.py` | What tools return: injected instructions, hidden text, exfiltration links, terminal sequences (PAH-O rules) |
| `appsec.py` | `pah appsec`: the user's own web app, read route handler by route handler for the sixteen holes attackers try first (PAH-W rules), and the note an agent gets after writing a file with one ([appsec](appsec.md)) |
| `addresses.py`, `elsewhere.py`, `schemas.py`, `leftopen.py`, `confirm.py` | Which request leads to a line of the app; what its other files say about a place that looks like a hole; what a route says about its own input; doors left open without a dangerous call; `--confirm`, which asks the running app |
| `reach.py`, `signins.py`, `records.py` | Parts of `pah appsec`: request data followed through the app's functions to a command, a file or an address; login tokens, payment events and password checks, and the guards at the mount; records looked up by an ID in about thirty styles |
| `whose.py`, `appshapes.py` | Parts of `pah appsec`: whether a record belongs to somebody, told by its columns, and whether a query, a comparison or a guard asks for that owner; holes told by what code does instead of by its names (races, amounts below zero, events about money that nobody proves, codes that let somebody in, raw pieces of a query builder) |
| `frameworks.py`, `handed.py` | Parts of `pah appsec`: routes of tRPC, NestJS, Nuxt, Remix, React Router and Firebase functions in the shape the other checks read; services and repositories a route hands its data to, judged as part of that route; form schemas that let a role through; webhook signatures checked in another file |
| `modeltools.py` | Part of `pah appsec`: what a model writes in a tool call, followed to a command, a query or a file |
| `models.py` | Model files read without loading them: pickles, PyTorch, Keras, GGUF, NumPy, remote code (PAH-M rules) |
| `intel.py`, `names.py`, `lockfiles.py`, `review.py` | Registry and OSV lookups (opt-in), look-alike names, pinned versions, the model review (opt-in) |
| `outline.py`, `report.py`, `page.py` | What a report says and in which order; the terminal, JSON and SARIF; the page for a browser ([how it looks](design.md)) |
| `screen.py`, `progress.py`, `start.py` | Width, colors, quoting and the line that tells what is being read; the answer to a bare `pah`, `pah status` and `pah help` |
| `asking.py` | What a person reads when the guard asks before a step; the agent gets the reason as it is |
| `timeline.py`, `live.py`, `pages.py`, `demo.py` | The record of a session told as a story: in the terminal, while it happens (`pah live`), as a page, and with an attack that is played (`pah demo`) |
| `completion.py` | What the Tab key offers. The shell's own part is a dozen lines that ask `pah` |
| `pipes.py` | In which letters the reader of a pipe takes them: UTF-8, or the console's code page for PowerShell and `cmd` on Windows |
| `lang.py`, `data/ko.json`, `data/incidents.ko.json` | The reader's language: which one, the sentences in Korean, and particles that fit the word before them |
| `ci.py`, `mcp_server.py`, `cli.py` | GitHub Actions; the MCP server; the command line |
| `model.py`, `collector.py` | Findings, rules registry, reports; one file's findings, deduplicated |

## Where a change goes

- **A rule about what a file contains:** define it in `content_rules.py` with the incident or study behind it, add
  the pattern to `patterns.py` (or a shape to `campaigns.py`), and a malicious TrapRepo case with a benign twin in
  `bench/fixtures/traprepo/`.
- **A new kind of file that runs on its own:** a handler in the matching `surfaces/` module (or `packages.py` for a
  build or package manifest) that records the surface and marks what it runs as autoexec; the content rules then judge
  that code as code that runs on its own. Route it in `surfaces/dispatch.py` or `dispatch_packages`.
- **A way to hide code:** an operator in `bench/fuzz.py` first, then the decoding in `deobfuscate.py` (or, for a shell
  command, in `shellfold.py`, scored with `bench/shellgate.py`).
- **A real incident:** an entry in `pah/data/incidents.json` and its Korean in `pah/data/incidents.ko.json`, then `pah incident list --markdown > docs/incidents.md`.
- **A sentence a person reads:** in the command line both languages stand next to each other (`say("...", "...")`). What a rule says goes into `pah/data/ko.json`: `{}` is a
  gap for a name, `{*}` for a sentence that is looked up as well, and `{1/}` in the Korean text a first name that may be a word of the table, too. Where a sentence can be read
  in more than one way, the way counts in which the table knows the most letters. `tests/test_lang.py` reads the sentences out of the code and names those without Korean.
- **A lesson from the held-out test:** draw and push the next round first (`bench/independent.py plan --exclude`
  names every earlier sample, so none is drawn again; `--split` halves sets taken whole and sets one half aside for
  tuning), then study only samples that round will not measure. Pin each principle in `tests/test_heldout_lessons.py`
  with inputs written for the test (never code copied from a sample), and check it against the cached popular
  packages of earlier rounds before trusting it. Look at malicious samples by shape (strings emptied, hosts removed)
  and keep them in memory: excerpts printed to a file can be quarantined by antivirus, which means they touched disk.
- **An attack that shows only as a sequence:** a tag for the step in `behavior.act_of` if it needs one, the rule in
  `behavior.evaluate`, and a chain with its ordinary counterpart in `bench/fixtures/drill-chains.json`.
- **A rule of the web guard:** the pattern in `scripts/build_webguard.py`, then run that script, which writes the file both engines read. Add the request it is for,
  and an ordinary one that looks like it, to `tests/webguard_vectors.json`, and measure with `bench/webbench.py`: a rule that refuses browsing costs
  more than it brings.
- **A model format:** a reader in `models.py` that lists what loading would import or call, and a case in
  `bench/fixtures/model_bytes.py` (assembled, never loaded) with its benign twin.
- **A new agent:** its configuration files in `surfaces/agent_configs.py`, its hook protocol in `hooks.py` and
  `agents.py`, its user-level files in `watch.locations()`.

Every change keeps the benchmark at 0 benign flagged, the fuzzer at 0 got past, and the 30 popular repositories
unblocked ([CONTRIBUTING.md](../CONTRIBUTING.md)).
