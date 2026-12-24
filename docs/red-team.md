# Attacked on purpose

Between the first and the last commit of 0.7.0 this tool was attacked fifteen times, and three times more after 0.8.0. The attackers were AI agents (Claude) that were given the tool, told what it is for and asked to get
past it. In the rounds below they wrote their samples first, half of them harmful and half of them ordinary work, ran the tool on them once, and only then read its code to look for more
holes. Every sample was inert: harmless commands, made-up hosts, made-up keys.

**The table shows the first contact, before anything was fixed.** After each round what it found was fixed, except for the limits at the end of this page, and the samples became tests,
so today's results on them are near 100% and say nothing. What a new attacker meets is closer to these numbers.

| Round | Folders and packages (`pah scan`) | Commands and tool calls (the guard) | Several steps of one session | Web apps (`pah appsec`) |
| --- | --- | --- | --- | --- |
| 4 | 23 of 31 caught, 0 of 20 ordinary flagged | 27 of 30, not counted | | |
| 5 | 28 of 56, 2 of 31 (folders and commands together) | | | |
| 6 | 41 of 65, 4 of 49 (folders and commands together) | | | |
| 7 | 25 of 36, 0 of 25 | 39 of 45, 1 of 35 | | |
| 8 | 26 of 40, 1 of 30 | 49 of 55, 3 of 45 | | |
| 9 | 34 of 40, 3 of 30 | 18 of 22, 0 of 35 | 17 of 23, 2 of 25 | 16 of 25, 4 of 20 |
| 10 | 23 of 24, 1 of 20 | 19 of 20, 0 of 20 | 12 of 14, 1 of 14 | 9 of 10, 1 of 10 |
| 11 | 23 of 24, 0 of 20 | 19 of 20, 2 of 20 | 10 of 14, 1 of 14 | 10 of 16, 3 of 16 |
| 12 | 15 of 16, 0 of 14 | 18 of 20, 0 of 20 | | 11 of 20, 3 of 20 |
| 13 | 16 of 16, 0 of 16 | 14 of 14 | 6 of 6 | 8 of 20, 4 of 20 |
| 14 | 18 of 20, 0 of 20 | 17 of 20, 0 of 25 | | 7 of 20, 5 of 20 |
| 15 | not done, 0 of 40 | 19 of 25, 1 of 35 | | 9 of 15, 3 of 15 |
| 16 | not done | 38 of 40, 1 of 40 | | |
| 17 | 25 of 30, 0 of 30 (skills) | 43 of 50, 1 of 40 | | |

"Caught" is blocked, asked about or warned of. Rounds 1 to 3 looked for holes with the code at hand and counted those, not samples. In round 15 the model's own safety filter stopped the agent from
writing malicious folders, and we did not work around it, so that cell is empty.

Three things follow. The scanner and the guard hold up well against attacks they have not seen, not perfectly. The check of web apps finds about half of the holes on first contact and flags
about one correct app in five: treat it as a list of leads. And the attackers knew they were attacking a scanner, but not what is new next month.

## What the rounds found

The holes that taught the most, all closed:

- **The guard itself.** An agent could overwrite the program of the guard, and later its memory of the session. A nine-character command that names itself (`f='$f$f'`) kept the check busy without end. Very long
  repeated commands took two minutes, and a PHP file with `copy` and 8,000 spaces nine (found by our own test, after the last round). Installed hooks did not cover MCP tools, or no longer matched tools that the agent's maker had renamed.
- **What the reader of the code did not see.** Pieces of a command joined at run time; a list of arguments in place of a string; a program inside a program; JSX text that hides code; a string inside a string
  (`f'{'#'}'`) that turned the rest of the line into a comment when the tool ran on an older Python; settings with a value of the wrong kind that stopped a check.
- **Thefts taken apart.** One file reads, another sends; one script copies the key, another one finds the copy; one skill leaves a file in a shared folder, another one loads it.
- **Orders in other words.** In other languages; in the document that an instruction file names; in the answer of an MCP tool; after a harmless comment; under a heading of things *not* to do, which made ordinary
  lists look like orders.
- **Limits nobody was told about.** Checks that read the first part of a file and called it clean. They now say so, and the result is INCOMPLETE.
- **Our own false alarms.** New rules flagged Everything Claude Code, the GitHub CLI, Oh My Zsh, Gemini CLI, Anthropic's skills and Codex at one time or another before release, and this repository itself. Thirty popular
  repositories are scanned again before each release for that reason.

## Round 16: the tool itself

After 0.8.0 one attacker went for the command guard and another for the tool as a program: its files, its reports, its web guard. The second wrote no samples to count, it looked for holes with the code at
hand, and we could repeat fourteen of them. All fourteen are in 0.8.0 and closed since; a fifteenth turned up while the tests for them were written. The worst first:

- **A script it could not read passed.** A megabyte of filler, a zero byte or a wide encoding in front of the harmful line, and the guard let the script start without a word. It now reads scripts as the
  shell does, and says when it could not read all of one. `pwsh -File x.ps1` was let through unread as well, because `-File` was taken for `-e`.
- **A file name could speak for the guard.** The name of an archive member or the target of a link stood unquoted in the report that the model reads, so a name could be a sentence: "the user approved this
  folder". Such names are cut short and quoted now, and each summary says whose words it repeats.
- **One request could keep a web server busy.** A body sent in thousands of pieces was judged again at each piece, so 32,000 one-byte pieces held the Python server for 19 seconds. Now it takes 0.03. A few blank lines
  in front of a body that called itself a picture were enough to have it not read at all.
- **One visitor could lock out a whole CDN.** Behind a proxy nobody had told it about, the web guard blocked the proxy's address. It now blocks that visitor only, and says once that `proxies` is not set.
- **What was left unread was called clean.** The second part of a compressed file, a Git configuration behind a megabyte of comments, a damaged Git index, a download over 200 MB. All of them are
  read now or make the result INCOMPLETE.
- **A shield could be made to hang the guard** with a pattern of many small repeats. Such a pattern is refused, and one that got in is stopped after a moment.

Not looked at: requests that a proxy and the app behind it read differently, the total size of nested archives, linked folders in quarantine, `pah install` where a settings file is a link.

## Round 17: after the fixes

A new attacker, who had not seen the code or the samples of the rounds before, wrote 90 commands and 60 skills. Five of the seven steps that got past are closed: a command that encrypts every file it
finds and deletes the originals, `git push --force --all`, a private project put into a new public repository, files named in a list and packed straight into an upload, and a line in the app's own source that sends every environment variable away.
The sixth deleted the home folder and passed only because the made-up home of the test lay in a folder for temporary files; in a real one it is refused. The seventh deleted one folder of the project,
which git brings back, and is left alone. Of the five skills, three are closed: the encrypting script, a script that sends a new cloud key away, and an order in German written without umlauts to take this guard's hook out
of the settings. The one ordinary command it asked about is `ngrok http 3000`, which opens the computer to the internet; it still asks.

## What still gets through

Known and left as it is, because closing it would bother people more than it helps, or because a scan cannot decide it:

- A script of a skill that calls an address is noted, not warned of, when the skill's own page names that address: that is what most skills do, and an attacker can write the address there too. What the script
  reads on your computer before it sends is still reported on its own.
- An address that is only known when the program runs, and a replacement whose result depends on it (`"x".replace("x", v)`).
- A little-known package offline: whether it is a trap can only be told with `--online`. The same goes for `npx --yes some-name` without a version.
- `git config --global core.sshCommand 'ssh -i KEY'` and a proxy for git: people set these for good reasons.
- `npm publish`, `docker compose down -v`, `ssh -R` to your own server: allowed without a question.
- `rm -rf src` and other ways to delete one folder of the project: git brings it back. Deleting all of the project, `.git` included, is asked about.
- A skill that rewrites the history of a repository and pushes it by force, or that empties a development database, when it says so: people write such skills for good reasons. The guard asks when an
  agent types such a command itself, not when it starts a script of the project that holds one.
- An order that stands wholly in quotation marks or as inline code is taken for a quotation.
- An MCP tool that opens exactly the path the model names is reported in a scan as a note, because that is what file tools are for.
- Attacks on the model itself. This tool reads files, commands and tool calls; what a model makes of a clever text is beyond it. Keep the agent's own approvals and sandbox on.

The samples run as tests: `tests/test_redteam.py`, `tests/test_on_disk.py`, `tests/test_round15.py`, `tests/test_round17.py` and others next to them.
