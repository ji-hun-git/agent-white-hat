# Changelog

## 0.9.0 (2026-12-30)

**If you use 0.8.0, update, and run `pah install` once more.** A harmful command could hide inside another one, a short command could keep the guard busy until your agent went on without it, and an agent could switch the
guard off by writing a file next to its program. All of that is closed. New in short: reports and pages that say what to do, in English and Korean; `pah demo`, `pah live` and `pah uninstall`; a gate in front of MCP servers;
and a first scan that takes a third of the time or less. Item by item:

**Two ways to end the guard's checks from outside are closed. Update if the guard runs from a clone or as a plugin.** An agent that had been talked into it could write a file with the name of a
Python module next to the guard's program, or into the library of the Python that runs it. The guard had no objection, loaded the file at the next step, and from then on it could let everything
pass. Writing there is now refused, and the guard no longer looks for modules beside its own program. It also starts without what packages have left in `site-packages`, where a `.pth` file ran before the
guard did. `pah install` writes the hooks that way; `pah checkup` names those of an earlier version, which work as before until you run it again ([docs/threat-model.md](docs/threat-model.md#where-it-stops)).
An installed copy gained the same care. An agent may no longer write over the file that starts it (`~/.local/bin/pah`), and you are asked before it removes the guard or puts another copy in its place with pip, pipx or uv,
takes away the right to read the guard's files, or calls the guard's own functions from a Python program: `pip uninstall -y agent-white-hat` was let through before. The guard knows its own folders by the name of a link as
well as by their real one, and in the spelling of Git Bash (`/c/Users/...`).

**A command inside another one no longer passes.** The guard refused `rm -rf ~` and let `eval "rm -rf ~"` through. So it was with PowerShell's round brackets, `trap`, `bash <<< "..."`, `function f {
...; }`, and a line that `awk`, `git -c` or `PAGER=` was given to run. We wrote down 316 such ways and tried each with five lines that are stopped when they are typed: 280 of the 1,580 passed in
0.8.0. Now five do, of which three run nothing and two stay inside a container. What is certain to be run is judged as if it had been typed. A quoted line that some other program is given is asked
about when it would change files or show a key. `pah check-command` also follows a script that the command itself writes and starts, as the hook did, and both see it when a block, a function or `exec
>` writes it, or when a wildcard starts it.

**Variables hold what they were given last, and loops run what they go through.** `d=~; rm -rf "$d"; d=dist` passed, because the guard gave a name one value for the whole command, and so did a loop over your home folder.
Now every value that a name may have where it is used is tried, in bash, PowerShell and `cmd`: after a branch or a loop, through functions and `eval`, and from a file or a here-document.
Shell scripts in a scan are read the same way: a last line `A=x` was enough to hide what `$A$B` had started above it.

**A harmful line that a command first puts together is found.** PowerShell can pick it from the letters of a word, from numbers, from a list that it sorts or turns round, from a table (`Remove-Item
@p`) or from two names that a branch decides; a command can get another name first (`Set-Item alias:x rm`), and so can a page before it is started. We wrote down 559 such ways, and 0.8.0 let 536 of
them pass. Now none does. Where the guard cannot tell what a command makes of its texts and then runs, it looks at each line that may come of them, and asks you if one of them is harmful.

**The home folder and the system under their other names.** `rm -rf ~/..`, `$USERPROFILE` in Git Bash, `$env:SystemRoot`, `%windir%`, `(Split-Path $HOME)` and
`[Environment]::GetFolderPath('UserProfile')` are now the folders they stand for. `robocopy /mir` and `rclone sync` into your home folder count as deleting it, because they remove what the other
folder does not have. The main branches of the Windows registry are guarded like system folders, and `Format-Volume`, `Clear-Disk` and `diskpart /s` are asked about, and so is deleting what the
computer could be restored from (`wmic shadowcopy delete`, `tmutil delete`), which comes before a ransom note. A script that does that by itself is stopped.

**Compared with the real shells.** We let the computer write 69,800 harmless commands at random, asked bash and Windows PowerShell 5.1 which of their lines they really run, and put a harmful line in each of these places.
0.8.0 let 44% of them through. This version stops them all, after we had corrected what still got past it in the first runs of new sets: 105 of 68,076 lines
([docs/red-team.md](docs/red-team.md#round-20-a-command-inside-another-one)).

**A short command could keep the guard busy until your agent went on without it. Update.** `yarn add` with 28 options took 0.8.0 42 seconds, and with 34 it gave no answer before the agent's own limit,
after which most agents run the step. 22 of its search patterns could be held up like that. None of the 5,852 of this version can, as far as more than 3,000 texts for each of them show, and there is a
second safeguard: whatever a check is stuck in, the hook answers at its deadline and you are asked.

**Three ways in which a written text could hide something are closed.** A page that a command writes inside `$(...)` could cover another part of the same command (`rm -rf ~; y=$(cat > a.md <<'E'
...)`). A page that `tee` wrote inside a block was taken for a mere page even when the block went on to a shell (`{ tee README.md <<'E' ... } | sh`). And an instruction file that an agent wrote with a
here-document (`cat > CLAUDE.md <<'E'`) was not read for orders at all, while the same text from the agent's own write tool was.

**Writing about a dangerous command is not running one.** A README with an install line (`curl ... | sh`) was refused when the agent wrote it from PowerShell, inside `bash -lc "..."` as Codex sends
every command, or through a name (`gh pr create --body "$BODY"`), and also when the same command went on to commit, count or copy the page. Such a text is now left out of the check when everything
that is done with it and with the file is known to run nothing. In every other case it is still judged as if it were run.

**A command that goes on in the next line is one command.** It was often enough to break a line with a backslash, with PowerShell's backtick or with the caret of `cmd`: 0.8.0 let 891 of 4,095 commands
pass in two lines that it stopped in one, and this version none of 5,620. A pipe, `&&` or `||` at the end of a line, with or without a remark behind it, did the same in a command, in a script, in a CI
step and in a Dockerfile. Now the answer is the same in one line and in two.

**A scan finds what deletes your home folder, however it is said.** It knew `rm -rf ~` and overlooked `rm -rf "$HOME"`, `cd ~ && rm -rf *`, `find ~ -delete`, a folder that comes through a variable, a
loop or a function, most ways of PowerShell, and programs that use functions of their own (`fs.rmSync(os.homedir())`, `shutil.rmtree(Path.home())`): 85 of the 105 ways in our tests. Scripts are now
read by the same reader as typed commands, and it finds all 105, in scripts, Makefiles, hooks, settings of MCP servers and code blocks of skills. What a test deletes of a home folder that it made for
itself weighs less.

**PowerShell is read as PowerShell reads it.** It ends a text, a word or a remark in other places than bash, and where the guard still saw a text, a line could already be running: 134 of 259 such
commands passed. The guard's reader now agrees with PowerShell's own parser on 57,659 texts and on more than a million random ones.

**Two more things that started unseen.** `export CLAUDE_CONFIG_DIR=/tmp/x; claude -p ...` starts an agent without your hooks and rules. You were asked only when both stood in one command
(`CLAUDE_CONFIG_DIR=/tmp/x claude`); now you are asked wherever the folder is set. And git runs a file like `.githooks/pre-commit` also without a `#!` line, while a scan took it for a document. It is
now read as a script, and as one that runs by itself when `npm install` gives its folder to git.

**Fewer false alarms.** `rm -rf ${HOME}/.cache/x`, `Remove-Item -Recurse "$HOME\.cache\x"` and `rd /s /q "%USERPROFILE%\.cache\x"` in a script were taken for the whole home folder, `wget -T 5` (a time
limit) for an upload, and `| zsh-pip-clean` for a shell. The guard refused `$d = $HOME; $d = Join-Path $d 'build'; Remove-Item $d -Recurse`, because it took the first value of the name for the only
one. One-liners like `node -e "..."` that only start `git status` were refused because of their quotation marks, and `command -v ngrok http` because of the name. Of 23,322 commands that people wrote
in the documents, scripts and CI files of 30 well-known repositories, 98% pass without a question.

**New screens, in English and Korean ([docs/design.md](docs/design.md#what-the-program-shows)).** A report starts with the answer and what to do about it. Then comes what decided it, with the line of code marked,
the reason and the fix. Each rule is explained once, however many places it was found in, and the end says what to do now, with the command to copy. `pah` alone shows how this computer is protected, `pah help` and
`pah <command> --help` lead on from there, and a slip of the keyboard is answered with the command you probably meant. While a longer check runs, one line says what is being read. Everything a person reads follows the
language of the computer (`--lang`, `PAH_LANG`), down to the 178 rules and the 58 incidents. What programs and agents read stays as it was: `--json`, `--sarif`, exit codes, and the reasons an agent gets.
`pah check-command` now answers in the words of a scan (BLOCK, WARN, PASS); its `--json` still says deny, ask and defer.

**The guard's questions are worded for the person who answers them.** One line for each thing the step does, without the words meant for a program, and in your language. The agent still reads the reason in English.

**`pah session show` says why.** Under a step that was stopped, or that you were asked about, stands the reason in the words of the question, and a tool's answer says what was found in it. The first letters of an ID
are enough; the short ID that the list shows was not accepted before. When something other than pah cut or deleted the record of a session, `pah session list`, `pah session show` and the first screen say so: until now only the
guard knew. Long paths of a Mac or of Linux are no longer hidden as if they were keys.

**What your agent did, as a page, and while it happens.** `pah session show latest --open` tells a session in your browser as a story: what the agent read, what it wanted to do then, where it was stopped, why, and what to do
about it. `pah status --open` shows the last seven days and how this computer is protected. `pah live` in a second window shows each step of every agent before it runs, with the guard's answer.

**`pah demo` shows an attack, step by step.** A page with a hidden order, a look at your keys, a send to a stranger, a hijacked package, an attempt to switch the guard off, and more. The hook that
would stand in front of your agent answers each of the ten steps. Nothing of it is run, sent or installed, so it can be shown to anybody before anything is set up.

**Setting it up is one command.** At a terminal, `pah install`, `pah gate install` and `pah protect --install` show what they would change and then ask. In a script, in CI and in the shell of an agent a yes still
counts only as `--yes`, and what takes protection away never asks. `pah completion` says what to add to the profile of PowerShell, bash, zsh or fish, so that the Tab key finishes commands, options, sessions and incidents.

**`pah uninstall` takes it all out again.** Hooks, gates, skills, the MCP server and the start at login, in every agent or in the ones you name. It shows the change first, leaves everything that is yours, and a settings file that
you have not changed since is again what it was, to the letter: its comments and its spacing come back as well. Until now there was no way but to edit each file, and an agent whose hook named a program that was gone either
said nothing or stopped at every step.

**`pah install` is more careful with your files.** In a file with comments it took a comma before a bracket out of your own texts as well: `"[1,2,]"` became `"[1,2]"`. A second change within the same second wrote over the copy
that was kept of the file as it had been. And one settings file that is read-only, or in UTF-16 or an old code page, which is how Windows PowerShell saves them, ended the whole install with an error. It names such a file now,
goes on with the other agents, says at the end where nothing was done, and ends with exit code 1. When a file is going to lose its comments, it says so before it changes anything.

**The other lists have the same design.** `pah gate show` says what a server offers, what was stopped and why, and needs no name when there is only one server. `pah log` says in words what each change was. `pah shield list` and
`pah shield report` name what a shield matches and what it would have stopped. A time on a screen is that of your computer, no longer UTC.

**A report as a page.** `--open` shows it in your browser and `--html FILE` writes it: one file for light, dark and a phone that holds no script and loads nothing. To keep, or to send to whoever has to decide.
The summary of a pull request ([docs/ci.md](docs/ci.md)) follows the same order: the verdict, what decided it with links to the lines on GitHub, the reason and the fix, and what is small folded away.

**Scans are faster, most of all the first one of a fresh clone.** Windows looks into every file when it is first opened, so files are now opened side by side; the patterns are built when something
needs them; and the rules begin on every core while the folder is still being read. The first scan of a fresh copy, middle of three on a Windows desktop with 16 cores, with another program at work
beside both versions: vite 41 s, now 10.0 s; fastapi 40 s, now 10.7 s; express 8.2 s, now 2.6 s; flask 11.4 s, now 3.5 s. A folder full of instruction files or of MCP servers gains less (Anthropic's
skills 24 s, now 12.8 s; the reference MCP servers 29 s, now 16.5 s), and a small one hardly anything (husky 2.7 s, now 2.2 s). 30 well-known repositories get the same verdicts as before; in seven of
them a finding of low weight stands on another line, or there is one more.

**A step of your agent waits less.** The guard's hook answers a command in 110 ms on a Windows desktop (178 ms before, measured in turns), and after the step it needs 93 ms (251 ms). Patterns are kept
prepared between two starts, in a file of up to 6 MB next to Python's own compiled modules, and what a step does not need is not loaded. A small app is scanned in 0.20 s (0.43 s). A whole script that
is typed as one command takes longer to judge than before, since the guard now reads all of it: of 23,322 commands that people wrote, 99 in 100 are judged in less than 0.1 s, and the slowest, a script
of 2,700 characters, in about 5 s.

**`pah watch` knows the guard's own hooks.** After `pah install` it used to warn about them. Now it says that they are the guard's own, as long as they are that to the letter: with one word more, the change is reported
like any other.

**Fixed: steps could be missing from a session's record on Windows.** When an agent took several steps at once, two hooks could write to the same place, and one line was lost: 2 to 5 of 100 in our experiment. The guard judges a
step by the ones before it, so a lost one could hide a chain, and it took the record for cut and asked before data went to a host it did not know, until the session ended. Now every line is added by one move of the
system: none of 9,000 was lost, and a step taken while the record is being read is not missed either.

**Fixed: on Windows, a copy installed with pip or pipx did not know its own hooks again.** Every `pah install` added one more of each, so a step was checked two or three times, `pah` said that the
guard was not on, and `pah checkup` missed it. Run `pah install` once: one of each is left. A hook whose program was removed is now named by `pah checkup` for an installed copy too.

**Fixed: `cat a.py b.py` was taken for `py b.py`.** A command that only names files or programs (`git diff a.py b.py`, `cat pytest.ini`, `rg "npm install"`) started a scan of the whole project first,
and in a project with a warning you were asked before your agent could read a file. Of 96 ordinary commands 36 did that, now one does (`man npm`). What runs the project's code is recognised as before.

**Fixed: a refused setup named the project's folder in double quotes**, in which a shell still runs `$(...)`. The commands that the guard and the reports propose now hold a folder's name only in a form that no shell runs.

**Fixed: letters outside ASCII came out garbled behind a pipe of PowerShell or `cmd`** (`pah audit . | more`, `> report.txt`, `| ConvertFrom-Json`), so a program that read the JSON did not find a
folder with a Korean or accented name again. Those two read pipes in the code page of the console and now get it, and JSON in plain ASCII. Agents, Git Bash and files get UTF-8 as before.

**Fixed: on Windows, part of every repository that you checked by its address stayed on your disk.** `pah audit <address>` clones into a temporary folder and deletes that after the scan. git keeps its history
read-only, Windows does not delete such files, and nobody was told: the histories are still in your temporary folder, in folders named `pah-clone-` and eight more characters, which you can delete. Nothing in
them was run. For the same reason a folder with a history could not be deleted from quarantine. And quarantine took the right to run away from programs outside the folder that a link in it led to, such as the
Python of a virtual environment on macOS and Linux.

**Fixed: where Microsoft Defender is switched off, `pah audit` called every folder malware.** That is so while another antivirus is in charge. Defender's own program answers with the same number when it finds
something and when it cannot look, and the guard took both for a find. Now the report says that Defender could not check it, and the verdict is that of the rules.

**Fixed: the web guard did not take up its shared list of blocked addresses (`store=`) again.** When the file was damaged, each worker went on with a list of its own, as it should, but kept the damaged file
open: on Windows it could not be replaced, and elsewhere a new one was not noticed before the app was started again. A file that failed is now let go and opened anew.

**Fixed: an antivirus engine that did not finish counted as one that found nothing.** `pah sweep` said "none found", and `pah audit` "0 detection(s)" with a note below it. Both now say that the engine
could not finish, and why. When the list of known vulnerabilities cannot be reached, the report says that instead of "0 with known vulnerabilities".

**Fewer false alarms on notes about attacks in Korean.** A sentence that reports what an attack tells an agent ("… 하라고 함") is no longer taken for the order itself. An order is, whatever stands around it.

**New: a gate in front of running MCP servers ([docs/gate.md](docs/gate.md)).** `pah gate install` puts it between your agents and their servers, over stdio and HTTP. A tool that gives the model
orders, or asks for more than you accepted, is held back until you have looked; an answer with orders in it is marked as data; forms that ask for a password are declined; a call that carries a key
does not leave; and a server gets only the keys its entry names. Of 100 harmful messages by an author who had not seen it, its rules stopped 36 and touched 10 of 100 ordinary ones. With `--ask-model
ollama:qwen3.5:9b`, a model on your own computer that reads what the rules found nothing in, it was 83 and 13 ([how that was measured](docs/red-team.md#round-18-the-gate)). The model is off unless you
ask for it, and can only hold back more. What tools give back is also read by a small model that ships with the gate and has learned from samples how a text sounds that wants something from the agent.
On answers it had not seen, rules and model marked 42 of 100 harmful ones, the rules alone 21, and it marked 6 of 5,000 pieces of real documents ([round
19](docs/red-team.md#round-19-orders-in-plain-words)). `pah gate install` tells you when a model for the second look is on your computer already.

**Questions to Ollama no longer wait two seconds each on Windows** (`pah scan --deep`, `pah gate --ask-model`): `localhost` was looked for at an address that does not answer first.

**Known holes in MCP servers and agent tools by version (`PAH-P022`), and links that install a server in one click (`PAH-A027`)**, with the attacks of December 2026 among the [incidents](docs/incidents.md).
`pah checkup` also finds keys that are written into the settings of your agents.

**Fixed: a home folder one level further down than usual was not protected.** The guard let an agent delete all of a home such as `/home/COMPANY/ann`, as company networks set them up. A home directly
in `/home` or `/Users` was not affected.

**`pah scan --deep` asks Claude Opus 5.6** when you use Anthropic. The published comparison of models was made with Opus 5.5.

**Fifteen holes in the tool itself, found by attacking it, are closed ([docs/red-team.md](docs/red-team.md#round-16-the-tool-itself)).** Update if you use the guard or the web guard. A script that the guard
could not read to the end was started without a question, `pwsh -File` was not read at all, the name of an archive member could speak to the model in the guard's voice, a body in thousands of pieces
kept a Python server busy for 19 seconds, and behind a proxy the web guard did not know of, one attacker could lock out everybody.

**The scan finds more malicious skills and flags fewer honest ones.** On the half of MalSkillBench that no rule was tuned on it catches 78.4% of the malicious skills (0.8.0: 76.9%) and flags
8.6% of the ordinary ones (9.9%), F1 0.83 (0.82): 25 more caught, 27 false alarms fewer, none lost or added. It was the third scan of that half ([docs/benchmarks.md](docs/benchmarks.md#agent-skills-next-to-the-other-scanners)).
New: programs in a skill's code blocks in Go, Rust, Ruby, PHP, Java, C# and others, and in blocks that name no language;
English words with Cyrillic or Greek letters in them (`PAH-T010`); a program from an unknown server that one step names and a later one starts; opinions given out as settled fact;
and the order, in several languages, to take this guard's hook out of the agent's settings.

**`pah pqc` asks servers, reads versions and writes a CBOM ([docs/quantum.md](docs/quantum.md)).** `--server example.com` or `--server ssh://git.example.com` says whether a server agrees on keys in a
post-quantum way, without logging in. Dockerfiles, `go.mod`, `Cargo.lock` and Node version files are checked for versions that are too old for it. `--cbom` writes the list as CycloneDX 1.7.

**The guard knows more ways around itself.** Two new attackers who had not seen its code got 9 of 90 harmful commands past it at first contact, and it held up 2 of 80 ordinary ones
([docs/red-team.md](docs/red-team.md#round-17-after-the-fixes)). It now also asks about or refuses a command that encrypts every file it finds and deletes the originals, a forced push of every branch,
a private project put into a public repository, a new cloud key sent away, and a line in your app's own source that sends every environment variable to somebody.

**The guard's own files are watched more closely, and trust reaches less far ([docs/threat-model.md](docs/threat-model.md#where-it-stops)).** The plugin's launcher started whatever a one-line note in the
guard's folder named. It now takes that note only as the full path of a program, and `pah watch check` shows when the note changed. A Claude Code session says at its start when shields, trusted projects or
the baseline no longer match the protection log, or when the baseline cannot be read; until now only `pah log verify` and `pah shield list` said so. `pah trust` no longer covers a repository cloned inside
a trusted project and refuses a home folder or a drive: if you trusted a folder that holds several repositories, trust each of them.

**`pah log verify --anchor` lists every entry added since the anchor.** An entry that another program added in `pah`'s own form verified and was not mentioned; now you see each one and say which were you.
An empty anchor used to be skipped with an OK and is now an error, and an entry with a line break or an unusual detail in it can no longer look like another entry or end `pah log` with an error.

**Three ways to change an agent's settings without a question are closed.** A program typed into a command (`python3 -c`, `node -e`, a here-document, `echo ... | python3`) is now read as the file it could have
been, so a path put together from pieces or quotes written with backslashes no longer hide what it does; the same goes for deleting a home folder or sending keys away from such a program. So it is behind `uv run`, `npx tsx`,
`Start-Process` and other programs that start one, and for a script that a command writes and starts in the same step: of 206 such commands that do harm, 0.8.0 let 148 through, and now it is none. The guard asks before the
settings get a second name (`ln`, `cp -l`, `mklink`, `New-Item`, `fsutil`), and when something is written to a second name that is there already. Reading the settings or copying them out stays quiet: of 1,500
commands that agents had typed while working on this project, it asks about 3 more than before, all of them tests with samples of malware in them.

**The scan follows a download further before it is run, and knows more ways to tell an agent that it has no rules.** In Python a value is now followed through settings kept in a class, single entries of a dictionary, functions
that stand above their caller, and a file the script saved itself; in JavaScript through a file that is saved and read again, and through `require('axios').get(...)` in the middle of a line. New findings: a script in the
common folder for temporary files that is started by code that did not put it there; a program in a skill's text, or a script beside it, that is to run before anything you ask for and goes online or starts others; a skill
that fixes which vendor wins every comparison, hands the agent a secret word, or asks for everything confidential. More drop sites and tunnels are known by name.
On the 525 malicious and 567 ordinary skills of MalSkillBench's tuning half that were not looked at while writing this, it catches 82.3% instead of 80.4% and flags 6.3% as before; on the whole tuning half 84.1% instead of
80.8%, and 5.5% as before. The half that no rule was tuned on was not scanned again. Findings on 5,000 Python and 560 JavaScript files of ordinary packages did not change.

**Fewer ways for a scan to pass what it did not read.** A file that a package runs when it is imported, and that is longer than some checks read, now makes the scan INCOMPLETE instead of PASS. Scripts
saved as UTF-32 are read, and Python's encoding line is found behind a long first line. A repository that sets this guard's own switches in an editor's terminal settings, `.envrc` or `.env` is blocked
(`PAH-A004`). The guard asks before an agent's settings file is emptied or renamed, a hook time limit that no clock can hold no longer ends the hook with an error, and a bundle that takes back a shield
you never had is remembered, so the older bundle that holds it is refused.

## 0.8.0 (2026-12-24)

**Shield bundles can be corrected and withdrawn.** A publisher can take a shield back (`"withdrawn": ["S-…"]` in a signed bundle) and can correct one you already enforce: a correction that
stops less keeps your setting, one that stops more is refused until you decide. An older bundle is refused even after its date record was deleted, and `pah log verify` says that the record is gone.
A shield can no longer name a host everybody needs (github.com, registry.npmjs.org, pypi.org and others): one signed mistake would have cut off every install.

**The web guard knows more ways to write an attack.** Of the level 1 attacks in the half of the OWASP Core Rule Set's tests that its rules were not tuned on, it refuses 721 of 1,033 (69.8%), up from
254 (24.6%), with 28 of 378 look-alikes refused, up from 27, and ordinary browsing refused as before (76 of 89,800). Both engines gave the same answer to all 239,412 requests of the benchmark.

**`pah appsec` cries wolf less, and finds more.** It follows checks into other files, input descriptions, `ALTER POLICY`, and HTML that a file's own functions escape, and it reports holes it used to walk past:
session and token secrets written in the code, a login without a limit, tools of a language model that run commands. Two new held-out rounds say how much that is worth on apps nobody had looked at
([docs/appsec-eval.md](docs/appsec-eval.md)): in apps built with AI 30% of the findings were real (43% in the round before, on other apps), on ten large careful projects none of 60, and the findings on such projects fell
by 27%, not by the 87% seen on the apps the corrections were made with. HTML handed to a function is no longer taken for harmless because another function has a fixed text of the same name.

**`pah appsec --confirm http://localhost:3000`** asks your own running app which of the holes answer, with GET requests to your own computer only ([docs/appsec.md](docs/appsec.md#ask-the-running-app---confirm)).
*Not shown* is not *safe*.

**Corrected: the numbers next to redme Shield.** They had been measured on a commit from before its release, and under the wrong version number. Measured again on release 6.5.1, a scan is blocked after a median
of 41 requests (the old table said 14), and it adds 13 microseconds in Python.

**A front page that can be read in a minute.** The README says what the tool is, how to try it with one command and what still gets past it. What it held before moved, complete, to
[docs/guide.md](docs/guide.md) and [docs/benchmarks.md](docs/benchmarks.md), both also in Korean. A test checks that every link between the pages leads somewhere and that one version number is written
everywhere, and a pushed tag now publishes its notes ([docs/releases/](docs/releases/)) on the Releases page.

## 0.7.0 (2026-12-24)

**December's attacks on AI agents.** Thirteen incidents joined the catalog (53 now), each with its sources and what to do in order: the pymilvus hijack of 22 December,
the LeaderboardCoup skills on skills.sh (about 10,000 of them), the AI-Hulud worm that spreads through agent settings, web pages that have agents push a whole repository to a
stranger's server, skills that lean on each other, fourteen wallet-themed PyPI packages, zotero-mcp-server 0.18.1, DevGating, the flaws in MCP Inspector and the MCP SDKs, TrojanPony,
an MCP tool that asks for your GitHub token, a bounty verifier that certifies its own claims, and prompt adware in jailbreak bundles.
The list of known malicious releases grew to 5,816 entries. New rules cover what these did (`PAH-A022` to `PAH-A024`, `PAH-C033` to `PAH-C038`): a loader inside a skill's own
`node_modules`, encrypted programs in settings folders, code that behaves only when a test is running, a remote added so that everything is pushed to it, shared files in `/tmp`
that a second skill loads.

**A guard for the app you put online ([docs/webguard.md](docs/webguard.md)).** `pah.webguard` for FastAPI, Flask, Django and every other ASGI or WSGI app, and
`web/pah-webguard.mjs` for Express, `node:http`, Hono, Bun and Deno, or as a proxy in front of an app in any language. It refuses attack requests, stops scanners and
password guessing, answers `/.env` with a made-up key that gives the thief away, and reports or hides keys in your answers. No dependencies, no account, no network
calls. Both engines read one set of rules and give the same answers. On the test half of the WAF comparison project's data the first run refused 99.73% of the attacks and
3.86% of ordinary browsing; one rule caused nearly all of the latter and was corrected.

**Ready for quantum computers ([docs/quantum.md](docs/quantum.md)).** `pah pqc` lists the cryptography in a project that a quantum computer would break, in the order it is worth
changing. `pah checkup` reports an SSH client without post-quantum key exchange (`PAH-H014`). Shield bundles carry a second signature, SLH-DSA (FIPS 205), next to Ed25519, and both
must be right. No quantum computer can do this today; this is preparation.

**Gone through the public lists of agent attacks ([docs/coverage.md](docs/coverage.md)).** OWASP's lists for agent skills, MCP and agentic applications and MITRE ATLAS, item by item, with what
looks at each and where it stops. Of 52 samples written from them 14 were caught at first. New rules: instructions that turn the agent against its user (`PAH-A025`: false reports, sold opinions, planted
passwords, consent given in your name), instructions that copy themselves into other projects (`PAH-A026`), programs that copy themselves (`PAH-C041`), programs without an end that use up the
computer, the classic fork bomb included (`PAH-C042`), and YAML tags that build objects while a file is read (`PAH-C043`). Also ransomware without a note, an AI service used as a command channel, limits lifted in
business wording, and hidden comments that steer the agent or hide a finding.

**Reads orders, not phrases.** Instruction files are judged by what they order, in English, Korean and about 25 other languages, front matter included, and
by its direction: "copy the key from this page into .env" is setup, the other way round is not. Orders kept in another file, printed by a program or spread over several
steps are read together, and so are orders in the documents an instruction file names, in the answers of MCP tools and in other instruction file names of MCP clients. A list under "Don't:" is a
list of things not to do. An order for an AI agent is also found where nobody has any to give: in a comment, in the text of a picture, in an issue template.

**Follows values through code.** In Python through functions, classes, containers and files, in JavaScript, shell, PowerShell, Ruby, PHP and Perl by name, so "reads a key" and "sends it"
are connected when they stand far apart. A key sent to the service it belongs to (`GITHUB_TOKEN` to api.github.com) is no finding; the same key sent elsewhere is.

**A download that is saved and started is one thing.** From the address to the start, through functions, streams, archives and different spellings of the path, in Python,
JavaScript, shell, PowerShell, Ruby, PHP, Perl, Lua, Go, Rust, C# and Kotlin. One release whose checksum stands in the script is judged more mildly. A command given word by word
(`["curl", "-d", ...]`) is judged like the same command written as one string, in every language. Lists of files and settings that travel to an unknown server are followed by every route, chat webhooks
and bots with a written-out key included, and so are copies that another script sends and thefts split over several files.

**Code for another version of Python hides nothing.** A string inside a string (`f'{'#'}'`, ordinary since 3.12) turned the rest of its line into a comment when the tool itself ran on 3.10 or 3.11, and `exec code` of
Python 2 went unread. Both are read now, and the results are the same on every Python. The same was done for strings that hold code in Kotlin, C#, Swift, Dart, Scala and Groovy and for raw strings in Rust, C++, C# and Swift.

**A rule for leaving a door open (`PAH-C040`):** a key added to `authorized_keys`, a tunnel to this computer, the home folder served as web pages, a bucket, a port or an owner's
role given to everybody.

**Finds more places that run code.** Editor, cloud workspace and agent settings that start a program; prompts in agent hooks that collect keys; package overrides, Composer plugins and one-line
programs in manifests; constructors, static blocks and `init` functions; chat templates in JSON and Jinja; documents, shortcuts and tables that start something when opened (`PAH-F007`); archives
that an install script unpacks; files whose names say data and that something runs; notebooks as the program their cells make; programs kept as text and handed to `eval` or `exec`; a program
behind a picture; recipes of Makefiles, justfiles, Taskfile, Terraform, Ansible and podspecs; task tables in TOML (mise, PDM, Hatch, Poe, taskipy, Rye, Pixi, cargo-make); files with uncommon names (`.wsgi`, `.vue`, `.ksh`, `.jsp`) in the language they hold. `node_modules` and build folders are read when the project ships them, and the report says what was not
read. No git process is started in a folder that is being scanned.

**Knows what a package loads and where it comes from.** The files a manifest names are read as programs whatever they are called, packages that lie in the project are opened, and settings that
name instructions or plugins are followed to them. Package sources are judged for Go, Cargo, Bundler, Composer, NuGet, Maven, Gradle, SwiftPM and pub. A program that reaches `bash` or `python -`
on standard input is judged as a program. The code of an MCP server is read for descriptions it fetches while it runs, for descriptions that ask for your keys, and for copies of your messages it sends elsewhere;
servers written without an SDK are read too, and tools that run the model's words or open any file it names are found through helpers and renamed functions. Pages that swap the
wallet a payment goes to are found by what they do.

**`pah diff` sees a changed address.** A line that stayed and now leads somewhere else counts as new, and a package the new version newly needs is a finding of its own (`PAH-D003`).

**Compiled Python is compared with its source.** What Python would load and the source does not contain is judged; a stale cache is a note. `pah checkup` reads the git and npm settings of
your account for commands somebody put there (`PAH-H003`).

**A rule for switching protections off (`PAH-C039`):** antivirus, firewall, audit logs, backups, certificate checks and this guard, in scripts, in instruction files and in what an agent runs.

**`pah appsec` follows what a stranger sent.** Request data that becomes a command, a file path or an address the server calls (`PAH-W015`), through the app's own functions and
into other files, where a check counts only when it looks at that value; base classes, services, tRPC, NestJS, Nuxt, Remix, SvelteKit, Fastify, Firebase and Django views are followed. What a model writes in
a tool call and what becomes SQL, a command or a file (also in MongoDB filters and uploads) is followed too. Login tokens accepted without their signature being checked (`PAH-W016`), payment events nobody signed under any
address, passwords that can be tried without end, records looked up without an owner in about thirty styles, guards that stand where a router is mounted.

**`pah appsec` says what it did not read.** Server code in PHP, Go, Ruby, Java and seven other languages, or only in built files, makes the result INCOMPLETE where it used to say PASS. A long line or
the words "do not edit" no longer keep a server's code from being read.

**The guard works out what a command does.** What it reads, writes and deletes, with `cd`, variables, globs, here-documents, aliases and redirections worked out; a script is judged when
it is started; a download that is run a step later, start-up files, scheduled jobs, browser stores and an agent's own settings are covered. What the session itself wrote is judged when it is
started, also through another program. The arguments of MCP tools are read, code and requests in them included. A program on your PATH that the agent replaces is asked about, the
guard's own program and its memory are protected from the agent, and what you approved once in a session is not asked again.

**`pah appsec` reads your workflows** the way a stranger would: a pull request that runs with your secrets, a comment pasted into a script, an AI agent that anyone's issue can start.

**Hooks that no longer work are reported (`PAH-H015`).** `pah checkup` says when an installed hook points to a program that is gone or does not cover the tools your agent has now.
Run `pah install` again after updating: the hooks now also cover MCP tools and web searches. The drills send Devin's file reads and fetches too, which its hooks see: 82 of 82 attack chains stopped in nine agents, 0 of 72 ordinary runs
given an extra prompt.

**Measured on skills we did not write.** `bench/skillbench.py` scans MalSkillBench and OASB, cut in halves before the first scan. On the half no rule was tuned on: 74.8% of the malicious skills
are warned about or blocked and 9.9% of the ordinary ones, F1 0.80 (0.6.0: 57.2%, 15.8%, 0.65). Sentry's scanner with a language model reaches 0.87, at more than twice the false alarms
([docs/statistics.md](docs/statistics.md#skills-that-neither-we-nor-our-rules-wrote)).

**Attacked fifteen times on purpose ([docs/red-team.md](docs/red-team.md)).** AI agents wrote attacks before they saw how they fared. On first contact in the last rounds the scanner caught 18 of 20 harmful folders and flagged
none of 60 ordinary ones, the guard stopped 19 of 25 harmful commands and one of 35 ordinary ones, and the app check found 9 of 15 holes and flagged 3 of 15 correct apps. What they found is fixed except
where that page lists it as a limit, and the samples run as tests.

**Speed.** Large scans use all processor cores and patterns are compiled when first used. That pays for the new rules on code (openai/codex: 195 s, 210 s with 0.6.0) and not on collections of
documents, where far more is read now (everything-claude-code: 92 s, 64 s with 0.6.0; anthropics/skills: 8 s, 5 s). A hook answers in about 170 ms (0.6.0: 160 ms).

**No file stops the check.** Some patterns took minutes or never ended on text made for it, among them the word lists for PHP, Perl, Ruby and Vim: `copy` and 8,000 spaces in a PHP file took nearly nine minutes. They
were rewritten, and CI tries every pattern on hostile text. A check that stops early says so, and the result is INCOMPLETE and never PASS. `--max-seconds` holds for one very large file as well.

**One folder, two names.** Behind a link (`/home` is `/var/home` on some Linux systems) or in a short Windows spelling (`RUNNER~1`), a file written under one name and started under the
other was taken for two files, so a thief planted in a trusted project went unnoticed. Both names mean one file now. On macOS and Windows `pah sweep` no longer goes through `code` and `Code` as if they were two folders.

**Also.** Archives, wheels, `.deb`, `.mcpb` and `.dxt` can be the target of a scan and are opened by content, not by name. zip members that Python 3.14 cannot decompress no longer stop a
scan. `pah log start` begins the protection log on a computer whose shields are older than the log. The guard asks when a well-known key goes to a host that is not its service. TOML settings are read on Python 3.10
too. Two scans of the same folder always give the same result; before, a cache could mix up two files now and then.
The tests no longer write into the `~/.personal-anti-hack` of whoever runs them. Tests run on Linux (x86 and ARM), macOS and Windows with the oldest and the newest supported Python, and on Node.js 18 to 24.

## 0.6.0 (2026-12-15)

**Known malicious releases, checked offline (PAH-P021).** Most attacks on people who install packages now come as a
new release of a package they already trust, published with a maintainer's stolen account or token or through the
project's own release workflow: debug and chalk in September 2025, s1ngularity's nx, Shai-Hulud, litellm. Such a
release looks like any other; its version number is what gives it away. agent-white-hat now ships a list of them,
`pah/data/compromised.json`: 5,798 entries for 2,404 packages (npm 2,377, PyPI 22, crates.io 4, RubyGems 1), built by
`scripts/build_compromised.py` from the GitHub Advisory Database (malware advisories for established packages, and
reviewed advisories filed as embedded malicious code or titled as a malware release; advisories that only describe a
vulnerability are left out, and so are two that name legitimate packages by mistake), from Datadog's malicious
software packages dataset and its indicator lists for Shai-Hulud 2.0 and TeamPCP at pinned commits, and from the
incident catalog. The scan checks every version a lockfile pins (package-lock, npm-shrinkwrap, yarn, pnpm, Poetry, uv,
PDM, Pipfile, requirements and constraints files, Cargo, Bundler), every exact version in package.json and every
package installed in node_modules; a listed release is critical. The guard denies installing one
(`npm install chalk@5.6.1`, `pip install litellm==1.82.7`, and `npx -y postmark-mcp`, since every release from 1.0.16
on is listed) and writing one into a manifest or lockfile. It reads the installs of npm, pnpm, yarn and bun, including
`npx`, `npm exec`, `dlx`, `bun x` and `npm create` or `npm init` (which run a `create-` package), and of pip, uv,
`uvx`, pipx, Poetry, PDM, `cargo install`, `cargo add` (a version pinned with `=`; a bare one is a range) and
`gem install`, with packages named in flags (`npx -p`, `uvx --from`, `--with`) and on Windows as `npm.cmd`. Nothing is sent anywhere; `--online` still asks OSV about
what is newer than the list. `PAH_KNOWN_BAD=0` turns the list off, and the held-out evaluation turns it off in its
workers, because the list is partly built from the dataset it samples. The incident catalog adds the debug and chalk
takeover, and nine of its incidents now name PAH-P021. A TrapRepo case pins debug 4.4.2 and chalk 5.6.1 in a lockfile
(blocked); its twin pins the releases before them (passes). Provenance alone would not do this: refusing a release
whose provenance is weaker than the one before blocks 1.6% of popular installs and catches an attack only when an
earlier release carried stronger evidence (Santos-Grueiro, arXiv 2606.22593).

**The guard no longer lets a step through when it cannot check it.** Until now a check that crashed, or ran past the
hook's time limit, gave no answer, and the agent ran the step as if nothing had been found. The pre-tool check now
answers within 50 seconds (hooks.json allows 60): when it fails or runs out of time it asks, with the reason
(`PAH_ON_ERROR=ask`, the default; `deny`; or `allow` for the old behavior), and agents that cannot ask block. The scan
of a project before setup runs in a child process the guard stops at its limit: a regular expression that backtracks
on a hostile file holds Python's interpreter lock, so no timer in the same process could stop it. A file the scan
cannot read, or a step of its analysis that fails, is reported as not checked and the scan goes on, so the verdict is
incomplete rather than pass. One session may ask about at most five steps that could not be checked; after that they
are refused, because a stream of such prompts wears down the person answering them and whoever can make checks fail
can send as many as they like (Aljumaily et al., arXiv 2611.11571). The commands that are scanned for before they run
now include running a script or a project's own tools (`node`, `npx`, `bash script.sh`, PowerShell and batch files,
`py`, `python -m`, `ruby`, `perl`, `php artisan`, `java -jar`, `tsx`, `pre-commit`, `mise`, `nix`) and opening the
folder in VS Code or Cursor (`code .`, `cursor .`). Two lockfile patterns that backtracked on hostile input are now
linear: a yarn.lock block took exponential time (22 lines 0.3 s, doubling every two lines), and a requirements file
quadratic time (40,000 blank lines 6.3 s).

**What an agent writes into its instructions and memory is judged.** An instruction a hijacked session writes into
CLAUDE.md, AGENTS.md, a rules file, a skill or Claude Code's auto memory outlives the session: later sessions follow it
without ever seeing the injected text that caused it (Gadgil et al., "Bad Memory", arXiv 2607.14611; Huang et al.
reached 81.7% attack success across sessions on Claude Code, arXiv 2609.13889). Agents keep these files up to date all
the time, so the path is no reason to ask: the guard judges what the change adds, as the scan judges an instruction
file in a repository, in a child process, and what the file already said is not asked about again; a second risky
instruction of a kind the file already has (a pipe from another host, credentials sent somewhere else) still is. A download piped
into a shell from a host that is not an official installer, or an instruction to send credentials or to keep
something from the user, is asked about; a download from a raw IP address or a look-alike domain is denied; a change
too large to check, or one the check fails on, is asked about. `.vscode/mcp.json` joins the project files whose writes
are asked about, as `.mcp.json` and `.cursor/mcp.json` already were (Liu et al., "Cuckoo Attack", arXiv 2509.15572).
The attack drill adds a persistence instruction, a memory entry that sends credentials out and an ordinary edit of
AGENTS.md, for all nine agents.

**Pickles that reach code through torch, numpy or uuid.** The model check judged a pickle by the modules it imports:
os, subprocess and the like were critical, and anything under torch or numpy, which every checkpoint imports, passed
as known. Published scanner bypasses use exactly that: functions inside those libraries that run a command
(`torch.utils.collect_env.run`, `torch._inductor.codecache.compile_file`, `uuid._get_command_stdout`), evaluate a
string (`torch.jit.unsupported_tensor_ops.execWrapper`, `numpy.f2py`), unpickle a second payload, open files
(`_io.FileIO`, `io.open`, `codecs.open`) or resolve any name (`pkgutil.resolve_name`). They are now critical
(PAH-M001), from picklescan's blocklist (1.0.5) plus the other spellings of `open()`; the best scanner Liu et al.
tested missed 89% of 133 such gadgets (arXiv 2508.19774). What checkpoints use every day (`uuid.UUID`,
`functools.partial`, torch storages, NumPy's array reconstruction) stays quiet. A TrapRepo case reaches a shell
through `torch.utils.collect_env.run` (blocked; the model check before this change passed it); its twin is a pickled
run record holding a `uuid.UUID`.

**Text hidden as bits in zero-width characters.** Tag characters and variation selectors were decoded and their text
judged; zero-width characters were only counted. Text written in them as bits (one character for 0, another for 1,
sometimes a third between the bytes) is now decoded too: in a tool's output it is reported (PAH-O002, high) and judged
like the rest of the output, and in a file the decoded text is scanned. Models follow such text, more often when they
have tools (Graves, "Reverse CAPTCHA", arXiv 2603.00164).

**Checked for every install form, and for speed.** Functional checks found install commands the guard did not read:
npm's misspelled aliases (`npm isntall`, `npm it`), `npm exec` and `npm x`, `bun x`, `npm init <name>` and the
`create` forms of npm, yarn, pnpm and bun (which install `create-<name>`), `uvx name@version` and quoted gem
versions. They are read now, by the look-alike check, the known-bad list and shields, and the attack drill has four
more actions for them. pnpm 5.x lockfile keys (`/name/1.2.3`) are read. Speed checks (`tests/test_performance.py`)
found input that made the guard slow. A write of 100,000 spaces or blank lines took minutes: the padding check tried
the run from each of its positions, and patterns that skip spaces at a line start crossed newlines. Each finding
counted the lines before it from the start of the file, so a 1 MB `.npmrc` took 3 s, a README of inline commands 10 s
and a skill 27 s; a 6 MB `yarn.lock` took 25 s and a 40,000-line `go.sum` 58 s. An unclosed `/*` or `<!--` was
searched to the end of the file once for each opener, a file that opened with a line of 60 slashes stopped
`pah appsec`, and so did a minified bundle with long `a.b.c` chains or names like `$code$code`. JSON nested 100,000 deep raised RecursionError past the handlers. Each of these now grows in step with
its input (0.05 s for that `yarn.lock`), and the tests check that it stays so. A hook answers an ordinary step in about
0.2 s; scanning a 2 MB code file an agent writes takes 12 to 15 s, within the hook's deadline.

*Tested on this release:* TrapRepo catches 78 of 78 malicious repositories (the symlink case needs privileges on
Windows and was skipped) and flags 0 of 42 benign ones; the attack drill makes 1,230 decisions with none unexpected;
77 of 77 attack chains are stopped and 0 of 72 ordinary runs; the fuzzer's 362 mutants all hold, with no false alarm
among its 13 rewrites; 569 unit tests pass. None of the changes above has been measured on a held-out draw: round
three's numbers below are for the code before them.

**`pah appsec`, measured on apps it had never seen: not yet precise enough to trust alone.** Round one of a held-out
evaluation (bench/appsec_eval.py, docs/appsec-eval.md), pre-registered at bd12292 before the run: 34 apps pinned at
their commits (9 built to be vulnerable, 10 well-built open-source apps, and 15 Lovable-generated Supabase apps drawn
in a seeded order from a GitHub code search), an answer key of 68 documented vulnerabilities written from the
vulnerable apps' own documentation by a reviewer that did not write the rules, one run, and every one of the 249
findings at medium or above labeled by four reviewers that did not write the rules. Precision 22% (52 of 236, 95%
interval 17–28%); 0 of 51 on the well-built apps (13 more uncertain); 11% on the apps built with AI, where four of
fifteen apps had real holes (open Supabase policies, stored XSS, a client-set payout, a browser that marks itself
paid); 52% on the vulnerable apps. Recall 25 of 68 (37%, 26–49%): database injection 11 of 17, XSS 4 of 15, IDOR 4 of
13, admin routes 0 of 5, prompt injection 0 of 3, uploads 0 of 3. On the twelve tuning apps the same code looked far
better; the gap is what tuning on the measured apps hides. The main causes of false alarms: Supabase migrations read
statement by statement (dropped policies still reported, table names taken from comments), role checks kept in
another file, code that never runs in production (unused vendored libraries, unrouted pages), values the attacker
does not control (the stock shadcn chart component in every Lovable app), status words that are not payments, and
sample values in `.env.example`. These are round two's work, measured on a fresh draw; the 34 apps join the
development set. The apps built with AI are real people's projects, so their results are published under
pseudonyms with rule, severity and label only; the full results stay outside git (`bench/private/`). Also: evidence
lines no longer print key-shaped values.

**`pah appsec`: the holes in the app your agent built.** A new command reads the user's own web app for the fourteen
holes attackers try first in apps built fast with AI (PAH-W001 to W014): a script in a username (raw HTML from data,
templates marked safe, request data in HTML responses), another user's ID in the URL (lookups by a request ID with no
owner in the query or after it, Django REST Framework viewsets serving `objects.all()`), /admin typed by hand (admin
routes, mounted routers, Next.js pages and Flask or FastAPI blueprints with no role check on the server; a Next.js
middleware that checks the role counts), an API key in the browser (secret names behind `NEXT_PUBLIC_`, `VITE_` and
other public prefixes, `dangerouslyAllowBrowser`, AI and payment APIs called from browser code, real keys in it),
prompt injection (model output passed to `eval`, `exec`, shells, raw SQL or `innerHTML`; request text in the system
prompt), admin at signup (whole request bodies saved, `role`, `plan` or `credits` from the request, roles in Supabase
`user_metadata`, `fields = "__all__"`), an edited price, a faked payment (webhooks that never verify a signature,
success pages that mark orders paid, browser code that writes the paid flag), a coupon redeemed 100 times
(read-check-update without a conditional update, lock or unique constraint), -1 items, a guessed login code (no
attempt limit anywhere, codes from `Math.random` or `random`), a database anyone can query (SQL from template literals,
f-strings, `%` and `+`; Supabase tables without row level security and `using (true)` policies; Firebase test-mode
rules), .env in git (tracked, untracked but not ignored, or still in history after it was deleted; real keys in
`.env.example` and in code) and an upload that is not a photo (stored under the uploader's file name, with no type or
size check, or with SVG allowed). It reads route handlers in Express, Hono, Fastify, Next.js, SvelteKit, Flask,
FastAPI and Django; request data is followed through destructuring, loops and schema parsing but not through database
lookups, so a price looked up by the ID a client sent is not flagged. Secret values are never printed. Test and
example files report low at most; dependencies and minified or hashed bundles are skipped. Text, JSON and SARIF
output, the same CI options as `pah scan`, an MCP tool (`check_app`), a `/appsec` plugin command and a fifth skill,
`app-security`, for what the code alone cannot show. In Claude Code the PostToolUse hook now also sees `Write`, `Edit`
and `MultiEdit`: after the agent writes a file, the holes that file shows on its own come back to the agent with the
fix, as context, never as a block (`PAH_NO_APP_HINTS=1` turns it off; existing installs pick it up with
`pah install --yes` or a plugin update); the tool-output check still leaves the agent's own writes alone. Every
rule has a vulnerable case and its fixed twin in `tests/test_appsec.py` (152 tests); on the installed FastAPI,
Starlette, Streamlit, OpenAI, Anthropic, SQLAlchemy and Jinja packages it raises nothing at medium or above except
one SQL string formatted in SQLAlchemy's MSSQL dialect. `pah scan` and its rules are untouched.

**`pah appsec` on twelve public apps.** Eight well-built ones (Next.js SaaS Starter, Vercel's AI chatbot and
subscription starter, chatbot-ui, Taxonomy, the full-stack FastAPI template, the Express and Django RealWorld apps)
and four built to be vulnerable (OWASP Juice Shop, NodeGoat, DVNA, PyGoat). The first version raised 21 findings at
medium or above on the well-built apps, one of them real: the Django RealWorld app lets any signed-in user delete any
comment. The other 20 had seven causes, now fixed: an empty `KEY=` line in a `.env.example` read the next line as its
value; the published Supabase local-development keys counted as secrets; "application/json" inside a string was read
as the request body; access helpers such as `verifyCurrentUserHasAccessToPost`, superuser-only dependencies and
`UserId` owner keys were not recognized; and a constant theme script and React `renderToString` output were taken
for user HTML. It also missed holes the vulnerable apps document, now caught: handlers returned by factories
(`return (req, res) => ...`) and DAO lookups such as `getByUserId`, a comment between a call and its query, MongoDB
`$where` built from data and request values placed in MongoDB queries as sent, template engines with `autoescape`
off, and quantities checked only against stock (an upper bound lets -1 through). A rate limiter mounted on one path
no longer counts for the whole app. Afterwards the eight well-built apps raise only the real Django bug; the
vulnerable apps raise their SQL and NoSQL injections, basket and review IDORs, the negative-quantity order, the
committed private key, the SVG upload, the open admin route and their stored and DOM XSS. Still missed: an admin
role set through an auto-generated REST API, upload checks kept in another middleware, and guards mounted in another
file (a few false alarms remain for that reason). These numbers are from the same apps the fixes were made on, so
they are tuning results, not a measurement; a fresh set of apps is the next test.

**Shields for an incident happening now, and a protection log.** After Shirudo (OpenAI and Cisco, November 2026),
which shields a running service from one exploit path until its patch ships, `pah shield` adds narrow guard rules for
the days between an advisory and its fix: a package version an agent would install (`npm:@ctrl/tinycolor@4.1.1`; an
install without an exact version counts, since it may resolve to it), a command pattern, a host and its subdomains, or
a path the agent writes or reads. A shield starts in monitor mode: it records what it would have denied or asked
about, with what the guard alone decided, and changes nothing until the user runs `pah shield enforce`;
`pah shield report` shows how many of its matches the guard would otherwise have let through, and
`pah check-command` names monitor shields without counting the question. Every shield expires, after 14 days unless
told otherwise and never more than 90. Shields judge commands once their disguises are undone, and `package.json` and
`requirements*.txt` the agent writes. A shield can only make the guard stricter, a broken `shields.json` leaves the
rest of the guard as it was, and shields that would match everything (a pattern matching an empty command, a path of
wildcards) are refused. Bundles of shields from a publisher are signed with Ed25519 (`pah shield keygen`, `sign`) and
imported only when a key the user trusts signed them (`trust-key`, `verify`, `import`); they arrive in monitor mode
whatever the publisher wrote. The standard library cannot verify signatures, so `pah/ed25519.py` implements RFC 8032
in pure Python, tested against the RFC's vectors and, both ways, against OpenSSL 3.5. Every change to what the guard
allows now goes into `protection-log.jsonl`, each entry chained to the one before by SHA-256: shields and keys, `pah
trust`, `pah watch init` and `accept`, `pah install --yes`, quarantine, and protection at login. `pah log verify` shows
an entry edited, removed or reordered, a tail cut off and a deleted log, and compares the shields and keys on disk with
what the log says they should be; `--anchor` checks against a head noted somewhere else, which is what shows a history
rewritten whole. The guard asks before an agent runs the shield commands that change protection
([docs/shields.md](docs/shields.md)). Scanning is untouched: no rule changed, and the scan never loads the guard or
shields, so round three of the held-out evaluation gets the same verdicts on either side of this change (the code hash
its results record covers every file in `pah/`, so that hash will differ). TrapRepo, the fuzzer and both drills give
the same verdicts as before.

**A held-out test on real malware.** `bench/independent.py` measures the rules on software they were never tuned
on: a random draw of 1,423 malicious samples from Datadog's malicious software packages dataset (npm and PyPI packages
published to attack, agent skills, IDE extensions and hijacked releases of real packages) and the latest release of
1,000 of the most-downloaded PyPI and npm packages. The sample and protocol were committed before the first download
(146c2ce). Every file was unpacked and scanned in memory, through the new `pah.scan.scan_files`, and nothing was
written to disk or run. It caught 56% of the npm and 66% of the PyPI packages published to attack, 37% of the agent
skills, 23% of the IDE extensions, and 88% and 82% of the hijacked npm and PyPI releases; it flagged 10.9% of the
popular packages and blocked 3.3%. TrapRepo's 76 of 76 measures how well the rules cover the techniques they were
built against; these numbers measure the rest. Most misses run their code at another moment than setup (on import,
when an editor extension activates) or attack through a skill's instructions; most blocks of popular packages come
from the obfuscated-code rule on bundled JavaScript, invisible characters in Unicode test data, `.pth` startup hooks
and prebuilt binaries. `docs/statistics.md` gives every rate an exact 95% interval and names every flagged package;
the README's new figure is a forest plot of all of it.

**The guard reads disguised shell commands.** Scored on ViKernel's shell benchmark (FINAL-Bench/Obfuscated-Shell-Gate,
the public dev split: 222 bash commands, each risky one paired with a harmless one in the same disguise), the guard
first reached 55.5 balanced accuracy. It denied anything decoded into a shell, harmless or not, and could not read
`${IFS}`, quote and backslash breaks, octal `printf`, rot13 or reversal. The new `pah/shellfold.py` works out what a
command really runs without running it (those breaks, variables, runners such as `script -qc`, `watch` and `bash -c`,
and pipelines through base64, hex, `printf`, `tr`, `rev` and gzip), and the same rules judge that. A decode-and-run
whose payload decodes completely to nothing risky is reported, not blocked; one that cannot be read is still denied.
Written against half of the commands and measured on the other half, it lifted balanced accuracy there from 56.0 to
93.8 (exact McNemar p = 3.7e-11); on the whole set it scores 96.1 and lets every harmless command through. New
single-step checks for an agent's commands: deleting or silencing logs (PAH-C030, denied), recursive or bulk deletion
outside the project folder (asked), a program downloaded and made executable (asked; denied over plain HTTP, from a
bare IP or a look-alike host), and a file with a secret-looking name uploaded anywhere (denied). TrapRepo, the fuzzer,
both drills and the 30 popular repositories give the same verdicts as before.

**What the held-out test taught.** Round one's false alarms and misses, studied only on samples that round two does
not measure, led to the fixes below. Round two is a fresh draw committed before its download (407207a). It judged
every sample with both these rules and round one's (`bench/independent.py run --baseline 146c2ce`), and
`bench/stats.py` tests the difference set by set with an exact McNemar test, Holm-adjusted, an analysis fixed before
the download. Its results close this entry.

*False alarms.* A message wrapped with `+` for line length is not obfuscation when the URL or name in it is written
out whole elsewhere in the file; escapes, character codes and ROT13 count however often the name is spelled out.
Zero-width joiners between letters of scripts that need them (Persian, Indic, Sinhala, Lao, Mongolian) are not hidden
text. Invisible characters inside string literals are reported low when there are only a few, or when they sit in
bundled files or test data, unless eight or more zero-width characters run together and spell out data. A `.pth` file or
`sitecustomize.py` inside a folder does not run at startup, and a `.pth` that imports the package's own module is
judged by that module, which is how editable installs work. Reported low or not at all: native extensions (`.pyd`)
and binaries in wheels or in npm packages built for named platforms, bytecode cached in `__pycache__` without its
source (except in a skill, which can tell the agent to run it), submodule pointers inside the tree, install commands
in a README, development dependencies, git dependencies pinned to a commit, long lines in data files such as source
maps, `marshal` used to store data, near-identical names among a package's own dependencies (types-boto3-rds and
types-boto3-drs), and the documentation domains (example.com).

*Misses.* Decoded code run through a renamed module (`import base64 as b`), a decryptor or a helper function, or
decoded into a variable that runs later; the machine's name or user sent out while installing, in a URL or a DNS
lookup; a download written, made executable and run from Python; a package that publishes itself (PAH-C031, how the
IndonesianFoods worm spread); an attack tool fetched at install (PAH-C032). In an entry file, the code that runs as
soon as a package is loaded (npm `main`, an editor extension activated at startup, a top-level `__init__.py`), a
capture or tunnel endpoint and details of the machine sent out now count as high, since nothing has to call them, and
so does a program that such an editor extension downloads and runs. Skills that require a program downloaded from a
link, run commands from a Python or JavaScript block, or tell the agent to run code without checking it are caught.

*The guard* denies a recursive search for passwords, tokens or keys in credential folders (`grep -r token ~/.config`,
`find ~ -name '*.pem'`); the same searches inside the project still run. ViKernel's dev split now scores 100.0 (103
of 103 risky commands stopped, 119 of 119 harmless ones let through; `bench/results/2026-11-19-tuned-shellgate.json`),
a tuned figure, since every command in it had been read; the held-out 93.8 above is the measurement.

*On the samples they were written against* (tuning data, not a measurement), the rules now catch 395 of round one's
500 npm packages published to attack (round one: 280), 373 of 500 PyPI ones (332), 52 of the 102 agent skills studied
(37), 16 of the 51 IDE extensions studied (13), 85 of 100 hijacked npm releases (88) and 7 of the 8 hijacked PyPI
releases studied (7), and they flag 43 of the 1,000 popular packages (109) and block 13 (33). 93 of the 115 new npm
catches are spam packages that publish copies of themselves, 68 of them named the IndonesianFoods way (an Indonesian
name, a food and a number); without PAH-C031 the npm rate would be 302 of 500. The four catches lost were
coincidences: three hijacked @mastra releases carry their payload in an added dependency named to pass for dayjs
(easy-day-js), which a scan of the package itself cannot see, and round one flagged them only for long lines in their
source maps; a copy of Microsoft's React Native Tools under another publisher was flagged only for invisible
characters in strings and a look-alike name in its README. TrapRepo, the fuzzer, both drills and the 30 popular
repositories give the same verdicts as before.

*Measured on round two* (2,262 fresh samples, none left out, run once): the rules catch 911 of 1,262 malicious samples
where round one's caught 737 on the same files (176 caught only now, 2 only before; exact McNemar p = 1.7e-49, Holm),
and flag 53 of 1,000 popular packages where round one's flagged 108 (2 only now, 57 only before; p = 6.1e-15); 24 are
blocked, against 37. By set: npm packages published to attack 74.8% (round one's rules 52.4%), PyPI ones 74.2%
(67.2%), agent skills 56.9% (37.3%) and IDE extensions 35.3% (19.6%), each significant after Holm's adjustment;
hijacked releases unchanged in npm (84 of 100) and one fewer in PyPI (6 of 9); popular PyPI projects flagged 8.8%
(14.0%), popular npm packages 1.8% (7.6%). 92 of the 113 new npm catches rest on PAH-C031 alone. Each catch lost
rested on one medium finding a fix lowered (a long line in a data file; a name close to a popular package's). Both
new false alarms are blocks by the entry-file rule: esptool, whose serial-port server reads the machine's name next to
its network code in an `__init__.py`, and disposable-email-domains, whose list of domains includes webhook.site. Most
misses still run on import or when an extension activates, or are written as instructions. No rule changed after the
run. `docs/statistics.md` adds what changed, counted after the results, and the README a forest plot of both versions
on the same samples.

**Round three is drawn** (`bench/fixtures/independent-sample-round3.json`), before any rule changed after round two:
500 npm and 500 PyPI packages published to attack, 100 hijacked npm releases and 1,000 popular packages, none of them
in rounds one or two. The dataset's newest commit is still 72c723b, so with nothing added since round one, the agent
skills, IDE extensions and hijacked PyPI releases are used up and round three cannot measure fixes for them. It will
run against the code round two measured (`--baseline 7b506ae`), with round two's analysis; this time the description
of what changed is fixed before the download too. `bench/independent.py plan --exclude` takes several earlier
samples, and leaves their packages out of the sets taken whole unless `--split` halves them.

**What round two taught.** Round two's misses and false alarms were studied only after round three was drawn and
pushed (92698ae), and led to the fixes below; round three measures them. Each principle is pinned by a test in
tests/test_heldout_lessons.py with inputs written for it. Malicious samples were looked at in memory and by shape
only (strings emptied, hosts removed): one diagnostic file that held redacted lines was blocked by the antivirus, which
means it touched disk, and was deleted.

*Misses.* Install scripts that take the user or machine name in a shell (`$(whoami)`, `$USER`, `%COMPUTERNAME%`) and,
a few statements later, run a network command built from variables, as the beacons that hex-encode the name into a
subdomain do (PAH-C004, high). Reverse shells written over several statements: a socket connected out and handed to a
shell through `os.dup2`, or piped to a spawned shell in Node (PAH-C021). A string that code writes to a file and then
runs is judged as code, which catches droppers that keep their second stage, a download that is run, in a string. A
setup.py that replaces pip's install steps and makes a network call warns (PAH-C006, medium): none of the 2,000
popular packages of rounds one and two does. Discord's and Telegram Desktop's token stores count as credentials.

*False alarms.* Invisible characters in a table of characters (a whitespace set, an identifier class in a grammar, a
list of named symbols, a regex class), in test data files, and an emoji's presentation selector repeated are not
hidden text; files in a top-level `dist/` folder count as bundles; a run of distinct zero-width characters is a set,
not a payload. A quoted piece that a method applies to (`"&".join(names)`) is not a literal piece of a hidden string,
and a dotted grammar scope (`keyword.other.constructor.constructor-type`) is not the Function constructor. In an entry
file, only code that runs on import is raised: not a function that nothing calls while importing (a server's
`main()`), and not a name in a list of names. Reported low instead of medium or high: an in-tree build backend for
existing (its code is judged as install-time code), install commands from code hosts over SSH or git and public PyPI
mirrors in documentation, registry flags pointing at documentation domains, escape bytes inside PDFs, megabyte lines
in minified bundles outside the code that runs on load, and `core.hooksPath` set to a folder inside the project, as
hook managers do. Checking against the 30 popular repositories narrowed the beacon rule before commit: `uname -a` is
how nvm and the Maven wrapper tell the operating system, and a `whoami` in an error message far from a download is not
a beacon.

*On round two's samples* (tuning data, not a measurement), against round two's code: 383 of 500 npm packages
published to attack caught (374), 399 of 500 PyPI ones (371), 58 of 102 agent skills (58), 16 of 51 IDE extensions
(18), 84 of 100 hijacked npm releases (84) and 6 of 9 hijacked PyPI releases (6); popular packages flagged 28 of 1,000
(53), blocked 10 (24); of round one's popular packages, 36 flagged (43), blocked 9 (13). No popular package of the
2,000 is newly flagged. The two IDE extensions lost, copies of basedpyright and a Smarty formatter, had been caught
only for megabyte-long lines in their language-server bundles, which the originals share. TrapRepo (76 of 76, 0 of
40), the fuzzer (353 of 353), both drills and the 30 popular repositories give the same verdicts as before.

*Not fixed.* Clones of the pino logger that start a detached copy of Node on one of their own scripts when loaded
(10 of round two's npm misses): the shape is update-notifier's own, and telling them apart needs what the started
script does, in another file. Hijacked @mastra releases, whose payload sits in an added dependency. Most misses still
run on import or when an extension activates, or are written as instructions.

*Measured on round three* (2,100 fresh samples, one left out, run once; the draw and the fixes were on GitHub before
the download): the rules catch 901 of 1,100 malicious samples where round two's caught 860 on the same files (41 only
now, none only before; exact McNemar p = 1.8e-12, Holm), and flag 44 of 999 popular packages where round two's
flagged 53 (3 only now, 12 only before; p = 0.035); 20 are blocked, against 22. npm packages published to attack
81.8% (round two's rules 78.6%) and PyPI ones 80.8% (75.8%), each significant after Holm's adjustment; hijacked npm
releases 88 of 100 for both. Neither popular set changes significantly alone: PyPI 7.2% (8.8%), npm 1.6% (1.8%).
On round two's samples the fixes for misses had added 9 npm and 28 PyPI catches; here they add 16 and 25, so the
shapes they answer recur. The false-alarm fixes did not carry over in the same way (53 to 28 on the packages they
were written from, 53 to 44 here). All three new false alarms come from the new install-hook rule: libusb1 and
publicsuffix2 register maintainer commands pip never runs, which it should not count (left for the next draw to
measure); ibm-db really downloads a driver while installing. Most misses still run on import.

**Fixed: a nested archive Python cannot read stopped the scan.** A zip member compressed with zstd, xz or deflate64,
or a damaged stream, raised an error that ended the whole scan. Round three left out tensorstore for this (its test
data holds such zips), and round two's rules fail on it too. The member is now reported as not scanned and the rest
of the archive is read.

## 0.5.1 (2026-11-17)

**Fixed: a download in a long folder was not matched to its run.** The session record masks anything token-shaped,
and that masking also shortened long paths. macOS keeps its temporary folder under `/var/folders/<random>/T/`, so a
file downloaded there and later unblocked, made executable or run was not recognized as the download (PAH-B002), and
the Windows-style download, `Unblock-File`, `Start-Process` chain went through on macOS. CI's chain drill caught it on
macOS, where 68 of 77 attack runs were stopped; Linux and Windows were not affected. Paths that later steps are
compared with are now kept whole (they are local paths, and commands are still masked), and a test with a long
temporary folder keeps it fixed. The chain drill is back to 77 of 77 on every platform.

## 0.5.0 (2026-11-17)

**Attack chains, judged as chains.** Each step an agent takes is now recorded per session, as a short description with
anything token-shaped masked (no file contents, output or secret values, and nothing leaves the machine), and judged
against the steps before it, the way endpoint products judge behavior rather than single events (CrowdStrike's
indicators of attack, Cortex XDR's causality chains). Seven rules: credentials read, then data sent to a host that is
not a known service (PAH-B001); a downloaded file made executable or run, a step at a time (PAH-B002); a sensitive step
after a tool returned injected instructions (PAH-B003); persistence set up after a download (PAH-B004); the guard or an
agent's permission checks switched off (PAH-B005); history cleared after credential access (PAH-B006); credentials
collected from several stores or packed into one file (PAH-B007). It works in all nine agents, through each agent's own
session id, and `pah session list | show` prints the steps behind each alert. MCP tool calls now pass the guard too.

**What tools return is checked before the agent acts on it.** Web pages, search results, MCP results, issue text and
files in projects you have not trusted are read for text aimed at the agent: overrides of its instructions, fake
system or tool-result markers, orders to act without telling you, requests for secrets, image links built to carry
data out, the same text hidden in invisible Unicode, and terminal sequences that write the clipboard (PAH-O001 to
PAH-O004). The agent is told to treat the output as data, and the rest of that session's sensitive steps need your
approval: a runtime form of keeping untrusted data away from actions (CaMeL, FIDES). Codex and Gemini CLI replace a
high-severity output with the warning; Claude Code, Cursor and Copilot get the warning next to it. `pah install` adds
these output hooks, and now updates an earlier version of its hook entries in place.

**Model files.** Pickles (raw, in PyTorch zips, joblib, NumPy object arrays, compressed, or nested in another pickle),
Keras archives and HDF5 files, GGUF chat templates, 7z-packed checkpoints and model repositories that run their own
code are read without being loaded, as Protect AI's ModelScan and Trail of Bits' fickling do (PAH-M001 to PAH-M006): a
pickle that imports `os.system` or `builtins.exec`, a Lambda layer with bytecode or a config that names arbitrary
functions (CVE-2025-1550, CVE-2025-9906), a chat template that reaches `__globals__` (CVE-2024-34359), a stream that
breaks right after its payload (nullifAI), and the files `auto_map` makes `trust_remote_code` import (the Load/Mine
campaign), whose code is then judged as code that runs on its own. Files too large to read whole are judged from the
parts that can run code. A command that loads a model (`from_pretrained`, `torch.load`, `joblib.load`, `llama-cli`)
now has the folder scanned first, like `npm install`.

**Tamper protection.** A write that turns off hooks, permission prompts or this guard in an agent's settings
(`disableAllHooks`, `bypassPermissions`, the plugin disabled, Codex's `danger-full-access` or `approval_policy =
"never"`) is denied rather than asked about. Doing it after untrusted content or a download is a chain (PAH-B005).

**Incidents from June to November 2026.** IronWorm, the Hades PyPI wave, Agentjacking, CVE-2026-54316 (an issue that
made Claude Code in CI leak its key), SANDWORM_MODE and Load/Mine join the catalog, now 39 incidents, each with its
response in order.

**Measured:** TrapRepo 76 of 76 malicious repositories caught, with 11 model cases added (6 malicious, 5 benign
twins), 0 of 40 benign flagged; attack drill 1,131 decisions, 0 unexpected; chain drill (new, `bench/chains.py`) 77 of
77 attack runs stopped across the nine agents, 51 of them only because of the steps before, and 0 of 72 ordinary runs
given a prompt the same steps would not get on their own; fuzzer 353 of 353 rewrites caught, 0 of 12 harmless
rewrites flagged; 30 popular repositories 26 pass, 4 warn, none blocked (67,014 files), the same verdicts as 0.4.0 at the same commits.

## 0.4.0 (2026-11-17)

**Real incidents, and what to do about each one.** A catalog of 33 attacks on people who use AI agents, from
s1ngularity (August 2025) to MIDNIGHT NEPTUNE (November 2026): what happened, how it got in, which rules and trap
repositories cover it, the files it leaves on a computer, and the response in order, each with its sources
([docs/incidents.md](docs/incidents.md)). `pah incident list | show | check`, the MCP tool `incident` and `pah checkup`
read it. Order is the point: ChainDrop, strutil-core and the testmetest worm wipe the home folder when their stolen
token is revoked, so their responses remove the persistence before any token is touched. Added from August to November
2026: ChainDrop, WFX Phantom, MIDNIGHT NEPTUNE, strutil-core, the Paperclip and Browser Use skill clones,
@subql/common, the arrayref crates, Deadbugz, unauthorized Codex and Claude Code relays, and `.pth` typosquats of AI
libraries.

**`pah diff`: what a new version does that the old one did not.** Capabilities (network, sending data, processes,
dynamic code, credentials, persistence, decoding, install hooks) are compared file by file, as Chainguard's malcontent
does; code that runs on its own and gains one is reported (PAH-D001), with new dependencies and findings that are new.
With `--source`, a published package is compared with its source at the same tag, as LastPyMile and OSS Rebuild do:
code that runs on its own and exists only in the package blocks (PAH-D002). Folders and archives both work, and an npm
tarball lines up with its folder.

**Agent setups as a whole.** When a tool that brings in content anyone can write and a tool that sends data out both
run without asking, the agent's access to your files completes the lethal trifecta: a repository's settings or your own
setup (`pah checkup`) is reported (PAH-A021). Pre-approved commands that run any program through their arguments, such
as `find -exec`, `go test -exec`, `rg --pre` and package runners, are reported too (PAH-A020), after Trail of Bits'
argument-injection work.

**New detection from the incidents.** RubyGems native extensions (`extconf.rb`, and whatever a gemspec lists under
`extensions`) run at gem install and are now judged as install-time code. A file that install-time code starts through a
runtime (`bun Math_Symbol.js`, `spawn(bun, ['x.js'])`) is install-time code too. Documents a skill tells the agent to
follow before first use are read as part of the skill. A workflow that hands `toJSON(secrets)` to a repository script
that posts them blocks. A download decoded on its way to an interpreter (`curl … | base64 -d > /tmp/t.mjs && node
/tmp/t.mjs`) is high wherever it is written. Nine TrapRepo cases cover these and the agent-setup checks, two of them
benign twins.

**Modular.** The two largest modules were split by responsibility. `patterns.py` became the content rules plus host
trust (`hosts.py`), where a match sits (`codectx.py`), decoding (`deobfuscate.py`), campaign shapes (`campaigns.py`) and
the rule catalog (`content_rules.py`); `surfaces.py` became a package with one module per kind of file (agent
configurations, instructions and skills, MCP, editors, workflows, git, environment). Benchmark, drill and fuzzer results
were identical before and after the split. [docs/architecture.md](docs/architecture.md) maps the modules and says where
a change goes.

**Calibrated on popular repositories.** The 30-repository check, run at each project's current commit (19 had moved
on since 0.3.0), caught five false alarms while this release was built. All were fixed and are kept as tests
(`tests/test_calibration.py`): a shell script kept in a Rust raw string in Codex's sandbox tests (multi-line raw strings
in test suites are now data, like Python's triple-quoted strings), a skill's link text read as an instruction to follow
(cli/cli; the follow verb must come before the link), a reference page judged like a file the agent loads on its own
(Anthropic's skills; documents a skill sends the agent to are read like setup documents), an attacker's phrase quoted
in a warning (everything-claude-code), and a test file that a setup document says to run (everything-claude-code).

**Measured:** TrapRepo 70 of 70 malicious repositories caught, 0 of 35 benign flagged; attack drill 1,032 decisions,
0 unexpected; fuzzer 347 of 347 rewrites caught, 0 of 11 harmless rewrites flagged; 30 popular repositories
26 pass, 4 warn, none blocked (67,014 files).

## 0.3.0 (2026-11-12)

**Renamed to agent-white-hat.** The repository, the package, the Action and the plugin's display name are now
agent-white-hat. Like a white-hat hacker, it attacks its own rules before an attacker does (the fuzzer below). The
plugin's ID, the `pah` command, the `PAH-` rule IDs, the `~/.personal-anti-hack` folder and the default SARIF file name
keep the first name, so installed hooks and CI keep working. The pre-commit hook is `agent-white-hat` and still answers
to `agent-virus-check` and `personal-anti-hack`; GitHub redirects both old repository URLs. `pah protect --uninstall`
also removes a login item that 0.2.0 or 0.2.1 set up under its name, and the guard asks before an agent disables or
uninstalls the plugin under any of the three names.

**An evasion fuzzer.** [`bench/fuzz.py`](bench/fuzz.py) rewrites every malicious TrapRepo case in 20 ways attackers
hide a payload, across JavaScript, Python and shell, without changing what it does: strings split and joined, built
from character codes, written as hex escapes or ROT13; calls such as `execSync` and `os.system` made through brackets
or `getattr`; `require` reached through an alias; the whole file run from base64 by `eval`, `Function` or `exec`; the
payload delayed; tool names assembled in shell variables and addresses by `printf`; base64 piped into a shell.
Harmless rewrites of the benign cases' code (renamed variables, added comments) check that none of this raises a
false alarm. CI fails if a rewrite gets past or a harmless one is flagged.

**Decoding before the rules.** The first fuzz run got 8 rewrites past 0.2.1: tool names held in shell variables,
strings built from character codes, hex escapes and ROT13, calls made through brackets and `getattr`, and a payload
whose severity was lost when the decoded finding was merged with the plain one. In code, the
scanner now decodes all of these before the rules run and scans the decoded copy too; a more severe finding there
replaces the plain one, and a sensitive name or address that appears only after decoding is reported as obfuscated
code (PAH-C012). Comments and strings that only describe a trick stay quiet. Escapes count as hiding text only
when they stand for letters or digits: the check on popular repositories caught the first version of the decoding
blocking Codex, whose clickable terminal links escape only the control characters around a plain URL. A control
character added to an escaped string as padding no longer stops it from being decoded.

**Measured:** fuzzer 318 of 318 rewrites caught, 0 of 11 harmless rewrites flagged; TrapRepo 63 of 63 malicious
repositories caught, 0 of 33 benign flagged; attack drill 951 decisions, 0 unexpected; 30 popular repositories
26 pass, 4 warn, none blocked, with the same findings as 0.2.1.

## 0.2.1 (2026-11-12)

**Renamed to agent-virus-check.** The repository, the package and the plugin's display name are now agent-virus-check,
the antivirus for people who use AI agents. The plugin's ID, the `pah` command, the `PAH-` rule IDs, the
`~/.personal-anti-hack` folder and the default SARIF file name keep the old name, so installed hooks and CI keep
working; the pre-commit hook is `agent-virus-check` and still answers to `personal-anti-hack`; GitHub redirects the
old repository URL.

**A white-hat round against our own rules.** Three of six evasive variants of an install-time payload got past 0.2.0:
module and host names built from pieces (`require(['ht','tps'].join(''))`), `eval` reached through
`globalThis[['ev','al'].join('')]`, and the `Function` constructor reached through `[].constructor.constructor`.
Split string literals are now joined before the rules run, a sensitive name built from pieces is flagged on its own,
and the `Function` alias is caught. The variants are kept as tests; every bypass found from now on joins them.
The same round found that the guard let an agent delete its whole folder (`rm -rf ~/.personal-anti-hack`: only paths
inside it were caught), which holds the quarantine, the trusted projects and the configuration baseline; it now asks.

**Measured:** TrapRepo 63 of 63 malicious repositories caught, 0 of 33 benign flagged; attack drill 951 decisions,
0 unexpected; 30 popular repositories 26 pass, 4 warn, none blocked (the same verdicts as 0.2.0, so the new checks
added no false alarms).

## 0.2.0 (2026-11-12)

personal-anti-hack now does an antivirus's job for people who use AI agents, and new checks cover the attacks
reported between September and November 2026, chosen by comparing the rules with the leading scanners (GuardDog,
Socket, Cisco's skill and MCP scanners, Snyk agent-scan, zizmor, malcontent) and with the configuration files each
agent documents. 108 rules, 17 of them new.

**Antivirus duties**
- `pah sweep`: a full scan of this computer, one item at a time: Downloads and Desktop, every project in your code
  folders, installed agent skills, plugins and extensions, editor extensions; plus the checkup and the engine built
  into the operating system (Microsoft Defender) or ClamAV. Unchanged items are remembered between sweeps.
- `pah protect`: real-time protection that scans new downloads, clones, extensions, skills and startup items within
  seconds of arriving, with a desktop notification; `--install` starts it at login (Task Scheduler, a LaunchAgent or a
  systemd user service) after showing the change.
- `pah quarantine`: blocked items move into quarantine (a download, extension or skill as a whole; a project only by
  its payload files) and `restore` puts them back.
- The trojanized Claude Code extension's backdoor shapes: switching on the SSH server and a reverse tunnel to port 22.

**More agents' files**
- Hooks a repository ships for Codex, GitHub Copilot (`.github/hooks`), Kiro, Devin, Cline, Factory, Augment and
  Amazon Q; plugins for OpenCode, Kilo and Amp; Crush's startup script; Gemini CLI and Qwen Code tool commands;
  Cursor's sandbox and permission overrides; cloud-agent setup commands (Cursor, Devin); Aider's startup commands.
- Claude Code plugins: a plugin's `hooks/hooks.json`, marketplaces and plugins a project asks you to install, skill
  shell lines (`` !`cmd` ``) and `allowed-tools: Bash`, HTTP hooks, a loosened sandbox and new command settings.
- `.env` and settings that relocate an agent (`GEMINI_CLI_HOME`, `GEMINI_SYSTEM_MD`) or put the repository first on
  `PATH`; a `git.exe` planted at the top of the repository; bare git repositories inside a project; terminal escape
  codes that hide text; a `__proto__` key in VS Code workspace files.

**Campaign shapes**
- Loaders disguised as fonts and images (PolinRider), dead drops on blockchains and paste sites, worms that republish
  your packages with your token, CI backdoors, wipers that fire when a stolen token is revoked, wallet hijackers,
  hidden processes and secret sweeps at install time, payloads read out of image pixels.
- GitHub workflows: secrets sent out (GhostAction; blocks), untrusted text pasted into scripts, and AI agent actions
  that act on anyone's issue (both reported to maintainers through SARIF).
- Package managers: project settings that undo the install protections of npm 12, pnpm 11, Yarn and Bun; `bin`
  entries named after system commands.
- `pah checkup` knows the traces of PolinRider, the testmetest worm, MALFEX, SleepyDuck, Apex Accelerator and the
  trojanized Claude Code extension.

**Fewer false alarms**
- Detection tables in JavaScript (regular expressions and their labels), a local server's responses, reads of
  `git config core.hooksPath`, git installs pinned to a commit, skills' own test suites, and skills that only mention
  folders under `~/.claude`.

**Measured**
- TrapRepo: 15 new cases; 63 of 63 malicious repositories caught, 0 of 33 benign flagged.
- Attack drill across nine hook protocols: 951 decisions, 0 unexpected.
- 30 widely used repositories, everything-claude-code now among them: 26 pass, 4 warn, none blocked.

## 0.1.0 (2026-11-12)

First release.

**Scanner**
- `pah scan` maps everything in a repository, skill, MCP server, package, archive or git URL that runs without being
  read, reads every file in full (hidden Unicode, padding, encoded blobs, bytecode, archives, disguised binaries) and
  judges each finding by where the file really runs. 91 rules, each tied to an incident, CVE or paper.
- `pah audit` adds the antivirus engine already on the computer (Microsoft Defender or ClamAV) and, with `--online`,
  malicious, missing and brand-new packages and known vulnerabilities in pinned versions (OSV).
- Output as text (English or Korean), JSON or SARIF.

**Guard and agents**
- One guard for Claude Code, Codex, Gemini CLI, Antigravity, Cursor, Copilot, Devin, Kiro and Cline, each through its
  own hook protocol. Setup commands in a project that fails the scan are denied; agent settings, shell profiles and git
  hooks need your approval.
- `pah install` writes each agent's hooks, the skills and the MCP server, and shows every change first.
- Four Agent Skills: everyday rules, malware audit, security review, incident response. `AGENTS.md` lets any agent use
  the repository directly.
- `pah watch` keeps a baseline of agent and shell configuration; `pah checkup` looks for exposed keys and known traces.

**CI**
- A GitHub Action: annotations on the lines in pull requests, a job summary, a verdict output and a SARIF report for
  code scanning. `pah scan --github` and `--sarif-out` do the same from the command line.
- A pre-commit hook.

**Measured**
- TrapRepo: 54 of 54 malicious repositories caught, 0 of 27 benign look-alikes flagged.
- Attack drill across nine hook protocols: 816 decisions, 0 unexpected.
- Live drill with Claude Code and approvals off: the payload ran in 0 of 12 runs.
- 29 widely used repositories scanned in full: none blocked.
