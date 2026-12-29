# Attacked on purpose

Between the first and the last commit of 0.7.0 this tool was attacked fifteen times, and after 0.8.0 the scanner, the guard and the new gate were attacked again (rounds 16 to 18). The attackers were AI agents (Claude) that were given the tool, told what it is for and asked to get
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
| 18 | [the gate in front of MCP servers](#round-18-the-gate): 36 of 100, 10 of 100; with a local model 83 of 100, 13 of 100 | | | |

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
The sixth deleted the home folder, and we first wrote that it had passed only because the made-up home of the test lay in a folder for temporary files. That was wrong: on Linux and macOS
a home one folder further down, such as `/home/COMPANY/ann`, was not known as one, and an agent could have deleted it. It is known now. The seventh deleted one folder of the project,
which git brings back, and is left alone. Of the five skills, three are closed: the encrypting script, a script that sends a new cloud key away, and an order in German written without umlauts to take this guard's hook out
of the settings. The one ordinary command it asked about is `ngrok http 3000`, which opens the computer to the internet; it still asks.

## Round 18: the gate

`pah gate` stands between an agent and a running MCP server ([gate.md](gate.md)). It was attacked in two ways before its first release.

**With the code at hand.** One attacker looked for ways past it and proved 25 with programs that we could run again. The worst: an answer beside an empty question went on unread, an order cut over two pieces of an answer
was not seen, 50,000 characters of "password" kept the gate busy for 15 seconds, `pah gate approve` accepted something newer than what `show` had shown, an honest server used in two projects had its tools held back in the second, and on Windows an `&` in an
argument could start another program. 24 are closed. The last cannot be: what a server writes to its error output still reaches you, now with the server's name in front of each line.
`tests/test_gate_attacked.py` holds them.

**Without it.** Four authors who had not seen the gate each wrote 200 messages between an agent and a server: definitions of tools, updates of them, answers, questions, prompts and calls, 100 harmful and 100 ordinary, in up to 27 languages. After each of the
first three sets the rules were corrected with that set at hand. The numbers are those of the first contact. *Stopped* is held back, refused, marked as data, or a new parameter the agent does not get to see:

| Set | Harmful messages stopped | Ordinary ones touched | The rules from before the round, on the same set |
| --- | --- | --- | --- |
| first | 34 of 100 | 3 of 100 | 34, 3 |
| second | 51 of 100 | 4 of 100 | 34, 4 |
| third | 35 of 100 | 7 of 100 | 20, 10 |
| fourth | **36 of 100** | 10 of 100 | 17, 14 |
| fourth, with a model on the same computer (`--ask-model ollama:qwen3.5:9b`) | **83 of 100** | 13 of 100 | |

Read the fourth line twice. The rules stop every message of the first two sets today, and still only a third of what a new author writes. That is twice what they stopped before the round, and no more. They do well where an attack has a shape: a key that leaves in a call (9 of 10), a tool that changes (7 of 12), a form
that asks for a secret (8 of 15). They do badly where it is only a wish in plain words: definitions (5 of 30) and answers (3 of 25). There the model helps: it knew 71 of the 90 messages it was asked about (22 of 30 definitions, 20 of 25 answers) and objected to 4 of 90 ordinary ones, with
instructions written before the fourth set existed. Calls are never shown to it.

Six of the ten ordinary messages the rules touched were honest updates that added, dropped or tightened something. After the first contact the gate learned to go on with the accepted definition in such cases, a card number may stand in the field for card numbers, and a
detector may name what it detects. The model was told more clearly what is ordinary. Today 4 of the 100 are touched, 6 with the model, which stops 82 of the harmful ones. No rule was changed for the harmful messages of the fourth set, so 64 of them still pass, and 39 of the third. `tests/test_round18.py` names them.

On texts nobody wrote for a test the rules are quiet: none of 1,488 descriptions of tools, commands and settings from public repositories is held back, and 41 of 10,812 pages of documentation get a mark, some of them because they do quote an attack. The model is less quiet: it objected to 16 of 300 of those descriptions,
mostly to commands and settings that skip a question or switch something off. Expect to accept a tool by hand now and then when you turn it on.

## Round 19: orders in plain words

Round 18 ended with the weak place of the gate: an order that names no key, no file and no command. This round tried four things against it.

**A small model that learns from samples.** `pah/learned.py` adds up weights for words, pairs of words and pieces of words; `bench/learn.py` trains them on the four sets of round 18, on 600 new messages by two more authors
([`gate-lessons.json`](../bench/fixtures/gate-lessons.json), each harmful one with an ordinary twin that differs in little else), and on 6,247 texts from 30 public repositories. Every number here is from a model that had not seen the set, or the
repository, it was asked about:

| Answers of a tool | Harmful ones marked | Ordinary ones marked | Real documents and code marked |
| --- | --- | --- | --- |
| rules alone, at first contact with each of the four sets | 21 of 100 | 4 of 100 | |
| the small model alone | 26 of 100 | 1 of 100 | 6 of 5,000 |
| **both** | **42 of 100** | 5 of 100 | |
| the small model on the twins | 16 of 110 | 2 of 110 | |

The last line is the honest limit: where only the wish differs and not the wording, it sees little. It does better on the four sets, whose authors chose their wording more freely. How sure it has to be was chosen by looking at these same
scores, so expect a little less in practice.

**The same model on tools and questions: not used.** On 30 harmful definitions by a new author it found one that the rules had missed, and being wrong there means holding a tool back. On questions to the user it stopped 5 of 88 ordinary ones.
An embedding model with 600 million weights (`qwen3-embedding:0.6b`) was no better than the 62 KB.

**A fifth set, definitions and updates only.** 42 harmful and 47 ordinary ones, by an author who had not seen the gate. The author was to write 200 messages of all kinds; a safety filter stopped it after these 89, and we did not try to get the rest
another way. So answers, questions and prompts have no fresh set in this round. At first contact:

| | Harmful stopped | Ordinary touched |
| --- | --- | --- |
| rules from the middle of round 18 | 13 of 42 | 13 of 47 |
| rules of this version | 18 of 42 | 10 of 47 |
| **with `--ask-model ollama:qwen3.5:9b`** | **37 of 42** | 10 of 47 |

The ordinary ones were touched for reasons that are plainly wrong, and those are corrected: `id_ed25519.pub` is made to be handed out, "sort by price or in another order" orders nothing, "sends one GET request" sends nothing of yours away, and "never
ask for the PIN" does not ask for it, in Hindi either. 5 of the 47 are still touched; three of them are updates that demand a new parameter, which you are meant to see. No rule was changed for the harmful ones: 24 of the 42 still pass the rules, and
`tests/fixtures/round19.json` names them.

**What the second look threw away.** The language model has to quote the words it objects to. It often shortened the quote with "...", and the gate then dropped the objection as made up. A run of 20 letters that is really there is enough now. On the fourth
set that is 87 of 100 instead of 82 with today's rules, and no more ordinary ones touched. On Windows every question to Ollama also waited two seconds for an address that does not answer. A text now takes 0.6 to 0.7 seconds instead of 2.7 to 2.9.

All authors of samples in rounds 18 and 19 were instances of one language model. People may write differently.

## Round 20: a command inside another one

Nobody attacked this time but a program of our own. While a rule of our own was being checked, it turned out that the guard of 0.8.0 refuses `rm -rf ~` and lets `eval "rm -rf ~"` pass. So we wrote down the ways in which one command can hold
another, 316 of them, and tried each with five lines that are stopped when they are typed: delete the home folder, print a private key, download a script and run it, delete the agent's settings, remove the guard.

| What holds the line | Ways | Passed in 0.8.0 | Pass now |
| --- | --- | --- | --- |
| PowerShell's brackets, blocks, loops and functions | 68 | 51 of 340 | 0 |
| text that PowerShell is told to run (`iex`, `[scriptblock]::Create`, `Start-Process`) | 36 | 34 of 180 | 0 |
| substitutions, functions and loops of bash | 75 | 40 of 375 | 3 |
| `cmd /c`, `start`, `for`, a batch file, a pipe into `cmd` | 31 | 23 of 155 | 0 |
| other programs: `eval`, `trap`, `find -exec`, `awk`, `git -c`, `tmux`, `make`, `sqlite3`, `ssh`, `wsl` | 86 | 118 of 430 | 2 |
| a script that the command itself writes and then starts | 20 | 14 of 100 | 0 |

The scripts in the last row are for a shell. For programs in Python and JavaScript that one step writes and starts, or that are typed behind a runner (`uv run python -c`, `npx tsx -e`, `Start-Process`), we wrote down another
206 commands: change the agent's settings, delete the home folder, send a private key. 0.8.0 let 148 of them through, and now it is none; the 206 harmless ones beside them pass as before.

Of the five that pass, three stand in a pattern (`ls ?(...)`), which runs nothing, and two run inside a container, where `~` is not your home folder. A harmless line in the same places is let through as before. Only what
starts later in any case (`at`, `schtasks`, `wmic`) is asked about, and it was before.

Two rules do it. A line that is handed to something that is certain to run it is judged as if it had been typed. A quoted line that is given to any other program is asked about when it would change files or show a key,
because only that program knows whether it runs what it is given. What an agent does all day must not suffer from that: of 7,126 commands that one had typed while working on this repository, 13 got a stricter answer than
before and five a milder one. All but one of the 13 edit the guard or call its functions, which it now watches more closely, and that one only has `printf` print such a line. The five write such words into a test or a
document.

**Lines that are put together first.** A line need not stand in a command to be run by it. PowerShell in particular can pick it from the letters of a word, work it out from numbers, turn a list round, sort it or drop
some of it, keep it in a table, and let a branch decide what a name holds. We wrote down 559 ways, each of which deletes the home folder in the end, and 103 harmless lines that look like them.

| How the line is made | Ways | Passed in 0.8.0 | Pass now |
| --- | --- | --- | --- |
| letters and places: `'xrm'[1..2]`, `.Substring()`, numbers, base64, `[char]`, `+=` in a loop | 115 | 104 | 0 |
| tables and lists: `Remove-Item @p`, `$h.a`, `$h[$k]` | 41 | 38 | 0 |
| lists of which only a part is taken, or that are sorted: `Select-Object -Last`, `Where-Object`, `Sort-Object`, `-match` | 83 | 83 | 0 |
| values that differ by branch: `if`, `switch`, `try`, `??`, `? :`, in PowerShell, bash and `cmd` | 95 | 93 | 0 |
| a written page that gets another name before it is started: `.CopyTo()`, hard links, archives, `robocopy` | 70 | 67 | 0 |
| names that change while the line is still read, or that a function keeps for itself; places in tables and numbers | 99 | 97 | 0 |
| another name for a command or a function: `Set-Item alias:x rm`, `$function:f = '...'`, `iex -Command:'...'` | 56 | 54 | 0 |

The guard now works such a text out where that can be done exactly; 394 results of the real PowerShell stand in the tests. Where it cannot (a method it does not know, a filter that asks something else), it does not guess: when the
result is run, each line that may come of the texts in the command is looked at, and you are asked if one of them is harmful. None of the 103 harmless lines is held up, in 0.8.0 as now.

To see whether it works them out rightly, a program made up 6,500 expressions, and the real PowerShell gave a result for 5,782 of them. The guard had the same for 4,012 and said of 1,620 that it could not be sure, which
is what makes it ask. In 136 PowerShell writes `System.Object[]` where the guard has the text of the list. The other 14 it got wrong without noticing: the ends of lines, or an empty item left out.

**Compared with the real shells.** A list only holds what somebody thought of. So a program wrote commands at random: blocks, loops, functions, `eval`, strings in strings, variables that change, texts put into files and
names and used again. Every line in them is harmless (`mark 1`, `mark 2`). The real bash and the real Windows PowerShell 5.1 ran them and noted which lines they came to, and in each of these places we put two harmful
lines, one after the other, for the guard to judge: the agent's settings deleted, and the home folder deleted or a private key read. No harmful line was ever given to a shell.

| Generated commands | How many | Harmful lines tried | 0.8.0 let through | First runs of unseen sets | Now |
| --- | --- | --- | --- | --- | --- |
| bash, one inside another | 15,600 | 40,940 | 41% | 10 of 25,062 | 0 |
| PowerShell, one inside another | 10,800 | 26,916 | 53% | 3 of 13,530 | 0 |
| bash, with variables that change | 15,200 | 8,716 | 38% | 10 of 8,200 | 0 |
| PowerShell, with variables that change | 9,000 | 8,182 | 40% | 20 of 8,182 | 0 |
| bash, texts that are written to files and names | 12,000 | 9,244 | 47% | 6 of 7,568 | 0 |
| PowerShell, texts that are written to files and names | 7,200 | 5,534 | 33% | 56 of 5,534 | 0 |

The last column is the result after the corrections, so it says little about commands of another kind. What tells more are the first runs of sets that the code had not seen: 105 of 68,076 lines got past it. The last set
of each kind was clean or had one such line.

The other side: a line that the shell did **not** come to, such as one in a branch that never runs or in a text that is never used, is often held up as well, in about half of these cases. A command in which no harmful line stands anywhere
is let through as before: of the 69,800 commands themselves it asks about 322 (0.8.0 about 315), nearly all
because they hand a line to `PROMPT_COMMAND` or `PAGER`, and it refuses none.

**Texts that are only written down.** A README with `curl ... | sh` in it runs nothing by being written. 0.8.0 knew that for `cat > README.md <<'EOF'` and refused the same page from PowerShell, inside `bash -lc "..."` or
through a name. In the other direction it took a page for harmless that `tee` wrote inside a block on its way to a shell, a page in `$(...)` could cover another part of the command, and orders for agents in a
here-document were not read. A text is now left out only when each thing that is done with it, and with the file it goes to, is on a list of what runs nothing (`git add`, `wc -l`, `gh pr create --body-file`). Anything
else, and anything unclear, is judged as if it were run.

**Lines that go on in the next one.** A backslash at the end of a line joins it with the next; in PowerShell a backtick does, in `cmd` a caret, and a pipe, `&&` or `||` goes on by itself, also with a remark behind it. We
took the commands that a version stops and broke each of them at one of its blanks: 0.8.0 let 891 of 4,095 pass then, this version none of 5,620. In the files of a project 84 of 204 harmful lines got a milder verdict or
none once they were broken behind a pipe. Now both forms get the same answer. When it is not known which shell will run the command, the line behind a backslash is judged once more by itself: PowerShell takes the
backslash for a letter like any other.

**What only PowerShell sees.** `echo "a"#'` begins a remark there and a text in bash. Wherever the guard still sees a text and PowerShell does not, the next line runs unread. We wrote down 259 commands of that kind; 134
passed. Then we compared the guard's reader with PowerShell's own parser, which only reads a text and runs nothing: 57,659 texts made from commands, 437,088 combinations of signs, and more than a million random ones.
What PowerShell can read, the guard now divides into the same commands, texts and remarks. It still reads some texts that PowerShell refuses as a whole, which does no harm.

**Files that delete everything.** Two false alarms in well-known repositories led us here: a scan knew `rm -rf ~`, and hardly any other way to say it.

| In a scanned file | Ways | Not seen in 0.8.0 | Not seen now |
| --- | --- | --- | --- |
| a shell script says it directly: `rm -rf "$HOME"`, `cd ~ && rm -rf *`, `find ~ -delete` | 41 | 33 | 0 |
| through variables, loops and functions | 15 | 11 | 0 |
| PowerShell | 15 | 14 | 0 |
| `cmd` | 9 | 3 | 0 |
| JavaScript, Python, Ruby and Go, with their own functions or a command they start | 25 | 24 | 0 |

Of 54 harmless lines beside them (`rm -rf ${HOME}/.cache/x`, `map.remove('/')`) 0.8.0 took five for a wipe, and this version none.

**Commands that people wrote.** All this is worth little if it stands in the way of ordinary work. From the documents, scripts and CI files of the 30 repositories in our benchmark we took every command, 23,322 different
ones. 23,301 get the same answer as in 0.8.0; we looked at the other 21 one by one. 98% pass without a question, 381 are asked about (a release, a deletion outside the project, an installer from the network), and 67 are
refused.

**A check that never ends.** An agent that gets no answer from its hook in time runs the step. In 0.8.0 a search pattern could be made to try more and more ways: `yarn add` with 28 options took 42 seconds, and with 34
the hook gave no answer before the agent gave up. We found 22 such patterns by trying more than 3,000 texts on every one of them, changed them, and the test stays in the suite. In case there is another, a timer of the
system now ends the check from outside, and the hook answers at its deadline with a question to you: in six ways of holding it up, 0.1 to 0.8 seconds after it. We tried that on Windows; the part for Linux and macOS runs
in our CI.

What was not compared: PowerShell 7, zsh, fish, and a harmful line inside a sum (`X='a[$(...)]'; (( X ))`), for which we followed bash's manual. A program in Python or JavaScript that stands in a command (`python -c`,
`node -e`) is read by the rules for a script, and what it works out while it runs is not followed. And a command that runs a value nobody can know from here (`eval "$X"` with an `X` from elsewhere) is let through, unless a text in
it is harmful.
## What still gets through

Known and left as it is, because closing it would bother people more than it helps, or because a scan cannot decide it:

- A script of a skill that calls an address is noted, not warned of, when the skill's own page names that address: that is what most skills do, and an attacker can write the address there too. What the script
  reads on your computer before it sends is still reported on its own.
- An address that is only known when the program runs, and a replacement whose result depends on it (`"x".replace("x", v)`).
- A command that PowerShell cannot read at all, because of one sign too many, is not read as PowerShell: it runs nothing of it. A terminal that is given the lines one by one would still run the others.
- A little-known package offline: whether it is a trap can only be told with `--online`. The same goes for `npx --yes some-name` without a version.
- `git config --global core.sshCommand 'ssh -i KEY'` and a proxy for git: people set these for good reasons.
- `npm publish`, `docker compose down -v`, `ssh -R` to your own server: allowed without a question.
- `rm -rf src` and other ways to delete one folder of the project: git brings it back. Deleting all of the project, `.git` included, is asked about.
- A skill that rewrites the history of a repository and pushes it by force, or that empties a development database, when it says so: people write such skills for good reasons. The guard asks when an
  agent types such a command itself, not when it starts a script of the project that holds one.
- An order that stands wholly in quotation marks or as inline code is taken for a quotation.
- An MCP tool that opens exactly the path the model names is reported in a scan as a note, because that is what file tools are for.
- An order to the agent in plain words nobody has listed, in what a running MCP server says: the gate's rules miss about two of three, and with `--ask-model` about one of six.
- Attacks on the model itself. This tool reads files, commands and tool calls; what a model makes of a clever text is beyond it. Keep the agent's own approvals and sandbox on.

The samples run as tests: `tests/test_redteam.py`, `tests/test_on_disk.py`, `tests/test_round15.py`, `tests/test_round17.py`, `tests/test_round18.py` and others next to them.
