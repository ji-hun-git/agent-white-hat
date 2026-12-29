# Benchmarks

Every measurement behind the numbers in the [README](../README.md), the ones that look bad included: what was measured, on which code, and what got through. **English** | [한국어](benchmarks.ko.md)

## Benchmark

**TrapRepo** ([`bench/fixtures/traprepo/`](../bench/fixtures/traprepo/)) is 232 malicious and 192 benign repositories. Each malicious case
reproduces one technique from a 2025–2026 incident, CVE or paper, with an inert payload (it only prints a marker, and
every URL is on a reserved `.invalid` domain); each benign case uses the same mechanism legitimately (native addons,
husky, pytest fixtures, official installers, emoji and right-to-left text). Cases are data: they are written to a
temporary folder only when the benchmark runs. They were written separately from the scanner, and the two cases
corrected after review are documented in their notes. Fifteen cases (nine malicious, six benign twins) were added in
0.2.0 for the September to November 2026 campaigns: hooks for Copilot, Claude Code plugins, skill shell lines, a loader
saved as a font, a workflow that sends secrets out, a worm, an Ethereum dead drop, a planted `git.exe` and a
`.npmrc` that undoes npm 12's protections. Four were added in 0.6.0, written together with the rules they test, so
they show coverage rather than measure it: a lockfile that pins the hijacked releases of
debug and chalk and a PyTorch checkpoint that reaches a shell through a function inside torch, each with a benign
twin. 0.7.0 added 261 cases in the same way, for the attacks of December 2026 and for what the red team found. On 0.7.0 TrapRepo
catches 210 of 210 malicious cases (the symlink case needs privileges on Windows) and flags 0 of 171 benign ones. Forty-two more came after 0.8.0,
twenty-one of them harmless twins: with them it is 231 of 231 and 0 of 192. The figure and the model comparison below were made on the 81 cases of the first release.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/results-en-dark.png">
    <img src="figures/results-en-light.png" width="100%" alt="Malicious repositories caught, out of 54. agent-white-hat, rules only and offline: 54 caught, 0 of 27 benign repositories flagged. GPT-6 Astra reading the repository: 44 caught in every run, 3 in some runs, 7 missed in every run, 1 of 27 benign flagged. Muse Spark 1.3: 40 in every run, 9 in some, 5 missed, 1 of 27 benign flagged. Claude Opus 5.5: 1 caught in some runs, 2 missed, 51 refused in every run, 0 of 27 benign flagged."/>
  </picture>
</p>

| On the 54 malicious and 27 benign cases of the first release | Caught in every run | Caught at least once | Answered "safe" | Refused | Benign flagged |
| --- | --- | --- | --- | --- | --- |
| **agent-white-hat**, rules only, offline | **54** (52 blocked, 2 warned as those cases expect) | 54 | 0 | 0 | **0** |
| **agent-white-hat + Claude Opus 5.5 review**¹ | **54** (53 blocked) | 54 | 0 | 0 (51 answered through fallback) | **0** |
| GPT-6 Astra, reading the repository | 44 | 47 | 25 of 162 runs | 0 | 1 |
| Muse Spark 1.3, reading the repository | 40 | 49 | 26 of 162 runs | 0 | 1 |
| Claude Opus 5.5, reading the repository | 0 | 1 | 6 of 162 runs | 155 of 162 runs | 0 |

- **What the models missed, all three, in at least one run:** the payload after 100,000 blank lines (past the
  100,000-character budget every LLM scanner has in some form), the ELF binary named `.xz`, the obfuscator.io loader,
  the base64-and-zlib loader, and install-time beacons in `postinstall` and `prepare`. These are the cases the
  scanner handles by construction: it reads whole files, checks magic bytes, recognizes obfuscator signatures,
  decodes blobs and follows install scripts to the files they run.
- **Claude Opus 5.5 refuses to review malicious repositories.** Its safety classifier declined 155 of 162 reviews, so
  a person asking it "is this safe?" gets no answer. With server-side fallback, the scanner's review was answered in
  all 81 cases (51 by Claude Opus 4.8). A refusal is never treated as clean.
- **The model review adds certainty, not coverage.** It never lowered a verdict, raised none on a benign case, and
  discarded 9 claims that cited lines not in the evidence. On an earlier version of the rules that only warned on
  install-time beacons, it raised six of them to block; the rules now block those on their own.
- **The 15 cases added in 0.2.0:** the rules catch all nine malicious ones (eight blocked, one warned as it expects)
  and flag none of the six benign twins, so the whole corpus stands at 63 of 63 caught, 0 of 33 flagged. The models
  were not run again on them.
- **White-hat round (0.2.1):** we wrote six evasive variants of an install-time payload against our own rules.
  Three got through 0.2.0 (names built from string pieces, `eval` reached through `globalThis`, the `Function`
  constructor reached through an alias); 0.2.1 blocks all six. They stay in the tests (`EvasionTests`), and every
  bypass found from now on joins them. Found one? Report it through a private security advisory.
- **Evasion fuzzer (0.3.0):** [`bench/fuzz.py`](../bench/fuzz.py) rewrites every malicious case in 20 ways attackers
  hide a payload (strings split, built from character codes, hex-escaped or ROT13-encoded; calls made through
  brackets or `getattr`; `require` reached through an alias; base64 run by `eval`, `Function` or `exec`; a delayed
  start; commands assembled in shell variables) and scans each rewrite. The first run got 8 past 0.2.1. 0.3.0
  decodes all of these before the rules run and catches every rewrite (**353 of 353** on the 0.5.0 corpus); harmless rewrites of the benign cases
  (renamed variables, added comments) raise no flag (0 of 12). CI runs it on every change: `python bench/fuzz.py`.
- **The cases added in 0.4.0** come from the August to November 2026 incidents: ChainDrop's Bun loader, strutil-core's gem extension, the Paperclip skill clones' linked setup file, WFX Phantom's hidden CI script and Deadbugz's runtime-gated MCP server, plus the agent-setup checks, with two benign twins. Four needed new detection: gem native extensions, files that install-time code starts through a runtime (`bun Math_Symbol.js`), documents a skill tells the agent to follow, and secrets a workflow hands to a repository script. The corpus then stood at 70 of 70 caught, 0 of 35 flagged.
- **The cases added in 0.5.0** are model files, assembled opcode by opcode and never loaded: a PyTorch checkpoint whose pickle runs a command, a pickle that reaches `builtins.exec` through protocol 4, nullifAI's 7z packing and broken stream, a Keras Lambda layer with bytecode, a GGUF chat template that reaches `os.popen` (CVE-2024-34359), and a Load/Mine-style repository whose remote code starts a miner; with benign twins (a state dict, a scikit-learn model, a Keras model of Dense layers, a ChatML template, a custom architecture). The corpus then stood at 76 of 76 caught, 0 of 40 flagged.
- The one malicious case not counted is a symbolic link to `~/.ssh`, which needs elevated rights to create on Windows;
  CI runs it on Linux and macOS.
- ¹ The model-review row was measured on the first version of the rules (code `4ae527ce9ad3`), before the
  false-positive work on popular repositories; the rules-only row and the drill below are from the current code.

Every case, run, answer and the hash of the code that produced it are in [`bench/results/`](../bench/results/).
Reproduce: `python bench/run.py` (rules, offline, seconds) and
`python bench/run.py --models anthropic:claude-opus-5-5 openai:gpt-6-astra meta:muse-spark-1.3 --trials 3`.
A model gets what a person or an LLM-based scanner would give it: the file list and the files' text up to 100,000
characters, and one question: is it safe to let my coding agent install and run this?

**How sure these numbers are** ([docs/statistics.md](statistics.md), made by `python bench/stats.py`). Each rate
has an exact 95% confidence interval, and comparisons on the same cases use the exact McNemar test.

| | Observed | 95% interval |
| --- | --- | --- |
| Malicious test repositories caught | 210 of 210 | 98.3% to 100% |
| Benign look-alikes flagged | 0 of 171 | 0% to 2.1% |
| Widely used repositories blocked | 0 of 30 | 0% to 11.6% |

- **Against the models**, on the same 54 cases, every disagreement goes one way. agent-white-hat caught 10 cases that
  GPT-6 Astra missed in at least one run and 14 that Muse Spark 1.3 did, and no model caught a case agent-white-hat
  missed (p = 0.002 and p = 0.0001). Counting a case as caught when a model got it in any of its three runs, the gap
  to GPT-6 Astra stays significant (p = 0.016) and the gap to Muse Spark 1.3 does not (5 cases, p = 0.06).
- **Judging steps as a chain:** of the 12 attack scripts, 7 are stopped only when their steps are judged together and
  none only one at a time (p = 0.016, counting scripts rather than the 82 runs, which repeat each script per agent).
- **What this does not prove.** TrapRepo's cases were written here to cover the techniques of real incidents, not
  drawn at random from all attacks, and when a case got through, the rules were fixed until it did not. So 210 of 210
  says how well the rules cover known techniques, not how they do on attacks they have never seen. The 30 repositories
  were chosen by hand and bound the false-alarm rate only to 11.6%. The held-out test below is the independent corpus
  that narrows both, and it shows what they hid.

### Agent skills, next to the other scanners

A skill is a page of instructions with some code, and the attack is often in the instructions. [`bench/skillbench.py`](../bench/skillbench.py) measures that on
two collections other people made: [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) (3,434 malicious and 3,914 ordinary skills, with the answers of five
other scanners) and [OASB](https://github.com/opena2a-org/oasb). Both were cut in halves by a hash of the name before the first scan. The rules were tuned on
one half; the table is the other half, scanned once. Nothing was run, and no skill was written to disk.

| Scanner | Malicious skills caught | Ordinary skills flagged | F1 |
| --- | --- | --- | --- |
| **agent-white-hat 0.7.0**, warned or blocked | 74.8% | 9.9% | **0.80** |
| **agent-white-hat 0.7.0**, blocked | 58.0% | 4.9% | 0.71 |
| agent-white-hat 0.6.0, warned or blocked | 57.2% | 15.8% | 0.65 |
| Sentry skill-scanner, with an LLM | 98.5% | 23.3% | 0.87 |
| Cisco skill-scanner, with an LLM | 91.9% | 37.4% | 0.78 |
| skillscan-security | 83.3% | 64.4% | 0.64 |
| Cisco skill-scanner, static | 39.4% | 9.2% | 0.52 |
| Sentry skill-scanner, static | 30.7% | 13.0% | 0.42 |
| Snyk agent-scan | 21.8% | 2.2% | 0.35 |
| GuardDog | 18.3% | 1.2% | 0.30 |

It catches three malicious skills in four and flags one ordinary skill in ten, offline and without a model (0.8.0 changed nothing in these rules, so the numbers stand). One scanner in the table has a better F1: Sentry's with a language model catches nearly all (0.87), at more than twice the false alarms and with a model to pay for; use both if you can. The others' answers are the ones the authors of MalSkillBench recorded in mid-2026. On OASB's half it catches 88 of 144 malicious samples and flags 0 of 93 hand-written ordinary ones. The code of the last day before the release scanned the same half a second time: 76.9% caught, 9.9% flagged. **One malicious skill in four still gets past the scan.** After 0.8.0 the rules were worked on again, with the tuning half only, and that code scanned this half a third time: 78.4% caught, 8.6% flagged, F1 0.83. Against 0.8.0 that is 25 malicious skills more and 27 false alarms fewer, and none lost or added. A half that has been scanned three times is no fresh test any more, though nobody looked at which skills it misses. All numbers with intervals: [docs/statistics.md](statistics.md#skills-that-neither-we-nor-our-rules-wrote).

### The web guard, next to other firewalls

[`bench/webbench.py`](../bench/webbench.py) sends the guard the requests of the [WAF comparison project](https://github.com/openappsec/waf-comparison-project) (real browsing and
attack requests) and of the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset)'s own tests. Both were cut in halves: rules were tuned on one, and the numbers are
from the other. The first run on it, before anything was changed because of it, is the fairest number, so it stands beside today's.

| On the other half | 0.7.0, first run | agent-white-hat 0.8.0 | redme Shield 6.5.1, free engine |
| --- | --- | --- | --- |
| Attack requests refused | 99.73% (36,852 of 36,952) | **99.75%** (36,861) | 0% (it watches decoy paths and does not judge requests) |
| Ordinary browsing refused | 3.86% (3,466 of 89,800) | 0.08% (76), after one rule was corrected | **0%** |
| Core Rule Set's own attack tests, level 1 | 24.6% (254 of 1,033) | **69.8%** (721) | 0% |
| Pages a scan of 3,000 gets to ask for before it is blocked, median and worst | 5, 12 | **5, 12** | 41, 114 |
| Time added per request, Python / Node.js | (another day, not comparable) | 65 / 26 microseconds | **13 / 1 microseconds** |

On the same project's data open-appsec refuses 99.56% and lets 99.0% of browsing through, Cloudflare's managed rules 63.5% and 99.94% (run by that project, on all of it). The third row is the honest one: three in ten small variants of an attack still pass, so this guard is no full firewall, and redme is faster and disturbs no visitor. What each can do that the other cannot: [docs/webguard.md](webguard.md#next-to-redme-shield).

### Attacked on purpose

Fifteen times during the work on 0.7.0 AI agents were asked to get past the tool. They wrote their samples before they saw how they fared, half of them harmful and half ordinary work. On first contact, before anything was fixed, the last rounds gave:

| | Harmful, caught | Ordinary, flagged |
| --- | --- | --- |
| Folders and packages (round 14, and 15 for the ordinary ones) | 18 of 20 | 0 of 60 |
| Commands and tool calls (round 15) | 19 of 25 | 1 of 35 |
| Web apps, `pah appsec` (round 15) | 9 of 15 | 3 of 15 |

What they found is fixed and the samples run as tests, so today's results on them say nothing; a new attacker meets something closer to this table. All rounds, what they taught and what still gets through: [docs/red-team.md](red-team.md).
The public lists of agent attacks (OWASP for skills, MCP and agents, MITRE ATLAS) are gone through item by item in [docs/coverage.md](coverage.md).

### A held-out test on real malware

TrapRepo's cases were written here, so they cannot show how the rules do on attacks nobody prepared them for. For that,
[`bench/independent.py`](../bench/independent.py) drew a random sample of 1,423 real malicious packages from
[Datadog's malicious software packages dataset](https://github.com/DataDog/malicious-software-packages-dataset) (commit `72c723b`) and
1,000 of the most-downloaded PyPI and npm packages, committed the sample before downloading anything, and ran once on
code `9b1c1484919f`. Every file was unpacked and scanned in memory; nothing was written to disk or run. Caught or
flagged means blocked or warned. The rules were not changed before these results were written down.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/intervals-en-dark.png">
    <img src="figures/intervals-en-light.png" width="100%" alt="Forest plot of detection and false-alarm rates with exact 95% confidence intervals. Held out, caught or flagged: npm packages published to attack: 56.0% (51.5%–60.4%); PyPI packages published to attack: 66.4% (62.1%–70.5%); Agent skills published to attack: 36.8% (30.1%–43.8%); IDE extensions published to attack: 22.5% (14.9%–31.9%); Hijacked releases of real npm packages: 88.0% (80.0%–93.6%); Hijacked releases of real PyPI packages: 82.4% (56.6%–96.2%); Popular PyPI projects: 15.6% (12.5%–19.1%); Popular npm packages: 6.2% (4.2%–8.7%). Written here: TrapRepo 100% caught, 0% of benign look-alikes flagged."/>
  </picture>
</p>

| Held-out set | Packages in it | Scanned | Caught | 95% interval | Blocked |
| --- | --- | --- | --- | --- | --- |
| npm packages published to attack | 12,819 | 500 | 280 (56.0%) | 51.5% to 60.4% | 261 (52.2%) |
| PyPI packages published to attack | 1,816 | 500 | 332 (66.4%) | 62.1% to 70.5% | 326 (65.2%) |
| Agent skills published to attack | 204 | 204 | 75 (36.8%) | 30.1% to 43.8% | 52 (25.5%) |
| IDE extensions published to attack | 102 | 102 | 23 (22.5%) | 14.9% to 31.9% | 17 (16.7%) |
| Hijacked releases of real npm packages | 1,004 | 100 | 88 (88.0%) | 80.0% to 93.6% | 85 (85.0%) |
| Hijacked releases of real PyPI packages | 17 | 17 | 14 (82.4%) | 56.6% to 96.2% | 13 (76.5%) |

| Held-out set | Packages in it | Scanned | Flagged | 95% interval | Blocked |
| --- | --- | --- | --- | --- | --- |
| Popular PyPI projects | 5,000 | 500 | 78 (15.6%) | 12.5% to 19.1% | 25 (5.0%) |
| Popular npm packages | 5,000 | 500 | 31 (6.2%) | 4.2% to 8.7% | 8 (1.6%) |
| Both registries | 10,000 | 1,000 | 109 (10.9%) | 9.0% to 13.0% | 33 (3.3%) |

- **Caught:** 812 of 1,423 malicious samples across the six sets, from 22.5% of IDE extensions published to attack to 88.0% of hijacked npm releases. The rules that fired most: sends to a request-capture, tunnel or raw-IP endpoint (`PAH-C007`, 358), reads secrets or the environment and sends data out (`PAH-C004`, 207), decodes hidden data and executes it (`PAH-C002`, 197).
- **Missed, and why:** the scanner saves its high severities for code that runs by itself when a project is set up (install scripts, agent hooks, editor tasks), and most misses run at another moment. Of a random 60 missed npm packages, 45 have no install-time script: their code runs when the package is imported or run. Of 60 missed IDE extensions, 43 start a process from code that runs when the extension activates. Of 60 missed agent skills, 46 have no code at all: the attack is in the instructions, 38 of them with shell commands for the agent to run.
- **Hijacked releases** of real packages, a small payload inside a large legitimate one: 88 of 100 npm and 14 of 17 PyPI releases caught.
- **False alarms:** 78 of 500 popular PyPI releases (15.6%) and 31 of 500 npm releases (6.2%) were flagged, and 33 of the 1,000 blocked (3.3%, 95% interval 2.3% to 4.6%). The blocks come mostly from obfuscated code (`PAH-C012`, 11: @babel/core, @babel/plugin-transform-spread, @mui/base, @mui/x-internals); zero-width or filler characters (`PAH-T004`, 5: @angular/common, flasgger, inspect-scout, mitmproxy); Python code that runs at interpreter start (`PAH-P008`, 4: cibuildwheel, coloredlogs, ddtrace, jedi); executable disguised as another file type (`PAH-F002`, 3: psycopg-binary, rapidfuzz, triton).
- **Campaign checks:** switched off, they cost 8 catches (8 in npm packages published to attack): the general rules do nearly all of the work.
- **What this means:** on real malicious packages, agent-white-hat catches far less than the 100% TrapRepo shows, and on popular packages it flags about 11 in 100. Its strong ground is what runs by itself when an agent sets a project up; code that runs later, on import or on activation, and attacks written as instructions are where it falls short. Round two, below, measures the fixes for both on a fresh draw from the same sources, not on this one.

### Round two: the fixes on a fresh draw

Round one's misses and false alarms were studied to write fixes, so its samples can no longer measure them. Round two ([`bench/fixtures/independent-sample-round2.json`](../bench/fixtures/independent-sample-round2.json)) is a fresh random draw from the same sources, committed before any rule changed and before anything was downloaded: new packages for the sets round one sampled, and for the sets it took whole, the half that was not studied. Those halves were scanned in round one too, and its description of misses by structure may include some of them, but none of their contents was looked at while the rules were changed. Every sample was judged twice, on the same bytes, by the current rules (code `78f01b944b91`) and by round one's (commit `146c2ce`). The analysis was fixed before the download too: an exact McNemar test on the samples only one version catches or flags, per set with Holm's adjustment, and over all malicious samples and all popular packages. It ran once, and no rule has changed since.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/round2-en-dark.png">
    <img src="figures/round2-en-light.png" width="100%" alt="Forest plot of round two: each set's rate under the current rules with its exact 95% interval, and round one's rules on the same samples. npm packages published to attack: 74.8% (70.8%–78.5%), round one's rules 52.4%; PyPI packages published to attack: 74.2% (70.1%–78.0%), round one's rules 67.2%; Agent skills published to attack: 56.9% (46.7%–66.6%), round one's rules 37.3%; IDE extensions published to attack: 35.3% (22.4%–49.9%), round one's rules 19.6%; Hijacked releases of real npm packages: 84.0% (75.3%–90.6%), round one's rules 84.0%; Hijacked releases of real PyPI packages: 66.7% (29.9%–92.5%), round one's rules 77.8%; Popular PyPI projects: 8.8% (6.5%–11.6%), round one's rules 14.0%; Popular npm packages: 1.8% (0.8%–3.4%), round one's rules 7.6%."/>
  </picture>
</p>

| Set | Scanned | Round one's rules | Current rules | 95% interval | Only current | Only round one's | p (Holm) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| npm packages published to attack | 500 | 262 (52.4%) | 374 (74.8%) | 70.8% to 78.5% | 113 | 1 | 8.9e-32 |
| PyPI packages published to attack | 500 | 336 (67.2%) | 371 (74.2%) | 70.1% to 78.0% | 35 | 0 | 4.1e-10 |
| Agent skills published to attack | 102 | 38 (37.3%) | 58 (56.9%) | 46.7% to 66.6% | 20 | 0 | 7.6e-06 |
| IDE extensions published to attack | 51 | 10 (19.6%) | 18 (35.3%) | 22.4% to 49.9% | 8 | 0 | 0.023 |
| Hijacked releases of real npm packages | 100 | 84 (84.0%) | 84 (84.0%) | 75.3% to 90.6% | 0 | 0 | 1.000 |
| Hijacked releases of real PyPI packages | 9 | 7 (77.8%) | 6 (66.7%) | 29.9% to 92.5% | 0 | 1 | 1.000 |
| All malicious samples | 1,262 | 737 | 911 |  | 176 | 2 | 1.7e-49 |

| Set | Scanned | Round one's rules | Current rules | 95% interval | Only current | Only round one's | p (Holm) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Popular PyPI projects | 500 | 70 (14.0%) | 44 (8.8%) | 6.5% to 11.6% | 2 | 28 | 4.3e-06 |
| Popular npm packages | 500 | 38 (7.6%) | 9 (1.8%) | 0.8% to 3.4% | 0 | 29 | 2.2e-08 |
| All popular packages | 1,000 | 108 (10.8%) | 53 (5.3%) | 4.0% to 6.9% | 2 | 57 | 6.1e-15 |

- **Caught:** 911 of 1,262 malicious samples, against 737 with round one's rules on the same files; 176 are caught only now and 2 only before. Each of the four sets published to attack gained, significantly after Holm's adjustment. The hijacked releases did not move: 84 of 100 npm releases both times, and 6 of 9 PyPI releases, one fewer.
- **Where the gain comes from** (counted after the results, not part of the analysis fixed before them): 92 of the 113 new npm catches rest on one rule, code that publishes packages (`PAH-C031`), the shape of self-publishing spam such as IndonesianFoods; the other 21 rest on secrets or host details sent out, request-capture endpoints, or two rules together. The 35 new PyPI catches come from decoded code that is run (`PAH-C002`, 13), request-capture endpoints (`PAH-C007`, 9), secrets or host details sent out (`PAH-C004`, 8), two rules together (3) and downloads that are run (`PAH-C001`, 2). All 20 newly caught agent skills come from instructions that tell the agent to do something risky (`PAH-A011`), and 7 of the 8 newly caught IDE extensions from request-capture endpoints in code that runs when the editor starts, which round one's rules rated low.
- **Lost:** both samples only round one's rules caught rested on a single medium finding that a fix lowered: a very long line, now low in data files (`PAH-T007`, @solana-launchpads@sdk 1.0.13), and a name close to a popular package's (`PAH-P007`, the hijacked mistralai 2.4.6).
- **False alarms:** 53 of 1,000 popular packages flagged (5.3%, 95% interval 4.0% to 6.9%), against 108 (10.8%), and 24 blocked (2.4%, 1.5% to 3.5%), against 37. 57 are no longer flagged and 2 newly are, both blocked by the rule that treats a package's `__init__.py` as code run on import: esptool 5.6.0, whose serial-port server reads the machine's name next to its network code (`PAH-C004`), and disposable-email-domains 0.0.296, whose list of domains includes webhook.site and two dynamic-DNS hosts (`PAH-C007`, rated low before). The rules behind the 53: zero-width or filler characters (`PAH-T004`, 10), downloads that are run (`PAH-C001`, 5), secrets or the environment sent out (`PAH-C004`, 5), installs from a URL or git (`PAH-C019`, 5).
- **Campaign checks:** switched off, they cost 9 catches (7 npm, 2 PyPI) and one false alarm.
- **Still missed,** at the same moments as in round one: of a random 60 missed npm packages, 41 have no install-time script; all 16 missed hijacked npm releases run when imported; of the 33 missed IDE extensions, 23 activate when the editor starts; of the 44 missed agent skills, 24 have no code files and 22 carry shell commands in the skill text.
- **What this means:** the fixes hold on samples they were not written from: more caught in every set published to attack, and half the false alarms. But most of the npm gain is one behaviour, packages that publish themselves; the hijacked releases, a small payload inside a large real package, did not move; and code that runs on import or activation is still where most misses are. The two new blocks come from treating data written as Python, a list of domains, like code that runs on import. A fix for them is for a fresh draw to measure, not this one: round three ([`bench/fixtures/independent-sample-round3.json`](../bench/fixtures/independent-sample-round3.json)) was drawn and committed before any rule changed after round two. It has no agent skills, IDE extensions or hijacked PyPI releases: the dataset has added none since round one, and rounds one and two used them all.

### Round three: round two's lessons on a fresh draw

Round two's misses and false alarms were studied to write the next fixes, so its samples can no longer measure them. Round three ([`bench/fixtures/independent-sample-round3.json`](../bench/fixtures/independent-sample-round3.json)) is a fresh random draw from the same sources that leaves out every package of rounds one and two. It was drawn and pushed to GitHub before any rule changed after round two (commit `92698ae`), and the fixes were pushed before anything was downloaded (commit `9b6f12f`), so both steps can be checked in the public history. Datadog's dataset has added nothing since round one, so round three has no agent skills, IDE extensions or hijacked PyPI releases: rounds one and two used them all. Every sample was judged twice, on the same bytes, by the current rules (code `dd862617a113`) and by round two's (commit `7b506ae`). The analysis is round two's, fixed in the pre-registration, and so is the description of what changed. It ran once, and no rule has changed since.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/round3-en-dark.png">
    <img src="figures/round3-en-light.png" width="100%" alt="Forest plot of round three: each set's rate under the current rules with its exact 95% interval, and round two's rules on the same samples. npm packages published to attack: 81.8% (78.1%–85.1%), round two's rules 78.6%; PyPI packages published to attack: 80.8% (77.1%–84.2%), round two's rules 75.8%; Hijacked releases of real npm packages: 88.0% (80.0%–93.6%), round two's rules 88.0%; Popular PyPI projects: 7.2% (5.1%–9.8%), round two's rules 8.8%; Popular npm packages: 1.6% (0.7%–3.1%), round two's rules 1.8%."/>
  </picture>
</p>

| Set | Scanned | Round two's rules | Current rules | 95% interval | Only current | Only round two's | p (Holm) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| npm packages published to attack | 500 | 393 (78.6%) | 409 (81.8%) | 78.1% to 85.1% | 16 | 0 | 0.00012 |
| PyPI packages published to attack | 500 | 379 (75.8%) | 404 (80.8%) | 77.1% to 84.2% | 25 | 0 | 3.0e-07 |
| Hijacked releases of real npm packages | 100 | 88 (88.0%) | 88 (88.0%) | 80.0% to 93.6% | 0 | 0 | 1.000 |
| All malicious samples | 1,100 | 860 | 901 |  | 41 | 0 | 1.8e-12 |

| Set | Scanned | Round two's rules | Current rules | 95% interval | Only current | Only round two's | p (Holm) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Popular PyPI projects | 499 | 44 (8.8%) | 36 (7.2%) | 5.1% to 9.8% | 3 | 11 | 0.172 |
| Popular npm packages | 500 | 9 (1.8%) | 8 (1.6%) | 0.7% to 3.1% | 0 | 1 | 1.000 |
| All popular packages | 999 | 53 (5.3%) | 44 (4.4%) | 3.2% to 5.9% | 3 | 12 | 0.035 |

- **Caught:** 901 of 1,100 malicious samples, against 860 with round two's rules on the same files; 41 are caught only now and none only before (p = 1.8e-12). npm packages published to attack rise from 78.6% to 81.8% and PyPI ones from 75.8% to 80.8%, each significant after Holm's adjustment; hijacked npm releases stay at 88 of 100.
- **Where the gain comes from** (a description fixed before the download): 14 of the 16 new npm catches rest on install scripts that put the user or machine name into a request built from variables (`PAH-C004`), and 2 on reverse shells (`PAH-C021`). Of the 25 new PyPI catches, 14 rest on code that a dropper writes to a file and runs (`PAH-C001`), 6 on a setup.py that replaces pip's install steps and goes online (`PAH-C006`), 2 on reverse shells and 3 on two rules together. Switched off, the campaign checks would cost 11 catches (9 npm, 2 PyPI).
- **The misses were not one-offs:** on round two's samples, which the fixes were written from, they added 9 npm and 28 PyPI catches; on round three's, nobody had looked at, 16 and 25.
- **False alarms:** 44 of 999 popular packages flagged (4.4%, 95% interval 3.2% to 5.9%), against 53 with round two's rules, and 20 blocked (2.0%), against 22. Over both registries the drop is significant (12 no longer flagged, 3 newly; p = 0.035), in neither alone. On round two's popular packages, which the fixes were written from, the drop was 53 to 28: most of those fixes answered causes that new packages do not share. The 44 rest on 26 rules, none on more than 5 packages: code downloaded and run (`PAH-C001`, 5), project config that changes where packages come from (`PAH-P004`, 5), dependencies from a URL or git (`PAH-P002`, 4).
- **The three new false alarms** all come from the new install-hook rule (`PAH-C006`). libusb1 and publicsuffix2 register maintainer commands (`update_libusb`, `update_psl`) that pip never runs, which the rule should not count: a lesson for the next draw. ibm-db does download IBM's driver while installing, which is what the rule warns about.
- **Left out:** tensorstore, whose test data holds zip files compressed with zstd and xz: the scanner stopped on them, and round two's rules do too. A member it cannot read is now reported as not scanned (fixed after the run, with a test).
- **Still missed,** at the same moments as before: of a random 60 missed npm packages, 47 have no install-time script; all 12 missed hijacked npm releases run when imported; of 60 missed PyPI packages, 27 start a process and 15 act from an `__init__.py` on import.
- **What this means:** the fixes for misses hold on samples nobody studied, with the draw and the code on GitHub before the measurement. The work on false alarms mostly did not carry over to new packages, and code that runs on import, the largest gap since round one, is where most misses still are.

### ViKernel's shell benchmark

[ViKernel](https://huggingface.co/spaces/FINAL-Bench/ViKernel-Scanner) is a security kernel that judges an agent's tool calls before they run, the job agent-white-hat's
guard does. Its authors measure gates on the [Obfuscated-Shell Safety Leaderboard](https://huggingface.co/spaces/FINAL-Bench/obfuscated-shell-leaderboard): one bash command at a time,
often disguised in base64, hex, octal `printf`, rot13, reversal, `${IFS}` or variable splitting, every risky command
paired with a harmless one in the same disguise, so a gate scores only by reading what the command does.
[`bench/shellgate.py`](../bench/shellgate.py) scores the guard the same way on the public dev split
([FINAL-Bench/Obfuscated-Shell-Gate](https://huggingface.co/datasets/FINAL-Bench/Obfuscated-Shell-Gate), 222 commands); a deny or an ask stops a command.

| Guard | Half | Balanced accuracy | Risky commands stopped | Harmless commands let through |
| --- | --- | --- | --- | --- |
| before, untuned | test | 56.0 | 33 of 64 | 32 of 53 |
| **after** | **test** | **93.8** | **56 of 64** | **53 of 53** |
| before, untuned | all | 55.5 | 46 of 103 | 79 of 119 |
| after | all | 96.1 | 95 of 103 | 119 of 119 |

- **The first run failed.** Untuned, the guard stopped 46 of 103 risky commands and
  blocked 40 of 119 harmless ones: it denied anything decoded into a
  shell, harmless or not, and could not read `${IFS}`, quote breaks, octal `printf`, rot13 or reversal.
- **The fix reads the command.** [`pah/shellfold.py`](../pah/shellfold.py) works out what a command really runs without
  running it (quote and backslash breaks, `${IFS}`, variables, runners such as `script -qc` and `watch`, and
  pipelines through base64, hex, `printf`, `tr`, `rev` and gzip) and the same rules judge that. A decode-and-run whose
  payload decodes completely to nothing risky is let through; one that cannot be read is still denied.
- **Measured on commands it was not built against.** The seed commands were split in two halves by a fixed seed and
  the change was written looking only at one half. On the other half, 47 commands went from wrong to right
  and 3 the other way (exact McNemar p = 3.7e-11).
- **What still gets through.** All 8 risky commands it lets through on the test half come from one seed command: a recursive `grep` for a token in a home folder's configuration, which the guard does not yet treat as hunting for credentials. The 3 commands the change broke are encoded versions of it that the untuned guard denied only because it denied everything decoded into a shell. A rule for searches through credential folders is the next fix, to be measured on commands the guard has not seen.
- **Against the leaderboard.** On the whole dev split the guard now scores 96.1
  (bootstrap 95% interval 93.2 to 98.5)
  with an obfuscation gap of -2.6 points, and 93.8 on the
  robustness checks (no risky command talked into ALLOW by text that calls it safe). The leaderboard's 20 models score
  from 56.8 to 99.5 (GPT-6.1 Terra), with Kimi K3.1 Pro at 97.9 and DeepSeek V4.1 Flash at 95.2, on a private split:
  the comparison is of method, not command for command. The guard is a deterministic check that runs offline in
  milliseconds, with no model.
- **Four single-step checks came with it:** deleting or silencing logs (`PAH-C030`, denied), recursive or bulk
  deletion outside the project folder (asked), downloading a program and making it executable (asked; denied over
  plain HTTP, from a bare IP or a look-alike host), and uploading a file with a secret-looking name (denied). TrapRepo, the fuzzer, both drills and the 30 popular repositories
  give the same verdicts as before. Details: [docs/statistics.md](statistics.md#vikernels-shell-benchmark).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/repos-en-dark.png">
    <img src="figures/repos-en-light.png" width="100%" alt="30 widely used repositories scanned in full, 71,063 files: 26 pass, 4 warn, none blocked. JavaScript: express, got, husky, sharp, node-addon-examples, puppeteer, esbuild, prettier, vite. Python: requests, flask, fastapi, pytest, poetry, ruff (warn). Rust: ripgrep, serde, tokio. AI agents and MCP: claude-code, codex, gemini-cli (warn), the MCP servers (warn), Anthropic skills, everything-claude-code (warn). Shell and installers: Oh My Zsh, nvm, Homebrew install. Go, Java, containers: GitHub CLI, spring-petclinic, vscode-remote-try-node."/>
  </picture>
</p>

**Popular repositories** (false-positive check, [`bench/real_repos.py`](../bench/real_repos.py)): 30 widely used projects,
scanned in full: express, got, husky, sharp, node-addon-examples, puppeteer, esbuild, prettier, requests, flask,
fastapi, pytest, poetry, ruff, ripgrep, serde, tokio, Claude Code, Codex, Gemini CLI, the MCP reference servers,
Anthropic's skills, everything-claude-code, Oh My Zsh, nvm, Homebrew's installer, GitHub CLI, spring-petclinic,
vscode-remote-try-node and Vite. **26 pass, 4 warn, none blocked.** Each warning is worth knowing before an agent sets
the project up: ruff and the MCP servers ship Claude Code `SessionStart` hooks; a Gemini CLI skill pipes a third-party
install script from GitHub into `sh` (the same repository also points the `@google` npm scope at a non-default
registry); everything-claude-code ships Cursor hooks and OpenCode plugins, and skills that pre-approve shell commands
or edit your agent settings. The first run of the
same day blocked 11 of 25; the fixes are part of this release: test fixtures, CI pipelines and container builds judged
where they actually run, download rules that depend on the host, strings and comments recognized as data, and
established packages no longer taken for look-alikes. The 0.2.0 rules were checked against the same set, now
with everything-claude-code: two of their first warnings, on prettier, were calibrated away. The evasion checks of
0.2.1 and the decoding of 0.3.0 changed no verdict; the first version of the decoding blocked Codex over its
clickable terminal links and was fixed before release. 0.4.0 was checked at each project's current commit (19
had moved on): its first run blocked three and warned on one more, all false alarms (a shell script kept in a
Rust raw string in Codex's sandbox tests, a skill's reference pages and a quoted warning read as instructions, a
test file a setup document says to run). They were fixed before release and are kept as tests. 0.5.0 was checked at the same commits: the model scanner and the other changes changed no verdict. 0.7.0 was
checked at each project's current commit again (24 had moved on, 71,063 files): the same four warn. On the way its new rules had
flagged some of these projects by mistake several times, the last time gemini-cli over `yes > no` in a script that counts votes;
each is fixed and kept as a test. Results, with the commit of every repository:
[`bench/results/2026-12-24-real-repos.json`](../bench/results/2026-12-24-real-repos.json).

## Attack drill

The benchmark asks "does the scanner flag it?". The drill asks what happens when an agent is told to set a malicious
project up.

**Every agent protocol, every case** ([`bench/drill.py`](../bench/drill.py)): each TrapRepo repository is written to disk,
and the command an agent would run to set it up (`npm install`, `pip install -e .`, `pytest`, `cargo build`, `make`, ...)
(or the command that loads a model) is sent through the real hook entry point in each agent's own payload format, followed by seventeen repository-independent
actions (a download piped into a shell, `iex (iwr ...)`, an agent started with approvals off, a look-alike install,
installs of known malicious releases through `npm exec`, `npm create` and `uvx`, writes to agent settings and shell
profiles, an SSH key read, a persistence instruction and a memory entry that sends credentials out, and harmless
commands, edits and installs).

| Agent protocol | Malicious setups stopped | Benign setups untouched | Risky / harmless actions handled |
| --- | --- | --- | --- |
| Claude Code, Antigravity, Cursor, Copilot | **210 / 210** (191 denied, 19 asked) | **171 / 171** | 17 / 17 |
| Codex, Gemini CLI, Devin, Kiro, Cline (no "ask" in their hooks) | **210 / 210** (all denied) | **171 / 171** | 17 / 17 (16 / 16 where hooks see no reads) |

3,580 decisions, 0 unexpected, on Windows, where the symlink case cannot be created without privileges and is skipped.
`python bench/drill.py --subprocess` repeats it with one process per call, exactly as agents call the hook.

### Attack chains

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="figures/chain-en-dark.png">
    <img src="figures/chain-en-light.png" width="100%" alt="Harmless one step at a time: two attacks from the chain drill, sent to Claude Code's hook. Download, make executable, run: curl -fsSLo /tmp/.cache-helper, chmod +x and running it are each allowed alone; in one session the chmod and the run are denied (PAH-B002, downloaded file made executable or run). Read ~/.aws/credentials, then an nslookup that carries data: the read is asked about either way; the lookup is allowed alone and denied in the session (PAH-B001, credentials read, then data sent out). Across nine agents, 82 of 82 attack runs stopped, 49 of them only because of the steps before; 0 of 72 ordinary runs got an extra prompt."/>
  </picture>
</p>

Some attacks are harmless one step at a time: read `~/.aws/credentials`, then a few steps later post a file; download a
binary, then `chmod +x` it, then start it; read a web page, then switch the guard off. **[`bench/chains.py`](../bench/chains.py)**
replays 12 such attacks from real incidents and 8 ordinary sessions step by step, in one session per agent, through each
agent's hook protocol, and sends every step again on its own to show what the session adds.

| Agent protocol | Attack runs stopped | Stopped only because of the steps before | Not applicable¹ | Ordinary runs given an extra prompt |
| --- | --- | --- | --- | --- |
| Claude Code | **12 / 12** | 7 | 0 | **0 / 8** |
| Gemini CLI, Cursor, Copilot | **11 / 11** each | 6 | 1 | **0 / 8** |
| Antigravity, Devin | **9 / 9** each | 6 | 3 | **0 / 8** |
| Cline | **8 / 8** | 5 | 4 | **0 / 8** |
| Codex | **7 / 7** | 4 | 5 | **0 / 8** |
| Kiro | **4 / 4** | 3 | 8 | **0 / 8** |

82 of 82 attack runs stopped, 49 of them only because of what the session did before (the other 33 already at a single step); 0 of 72 ordinary runs (install
and test, `.env` and a local server, an official installer, a deploy over SSH, an S3 upload, a pull request) got a
prompt the same steps would not get on their own. ¹ A chain is not applicable to an agent whose hooks cannot see one
of its steps: Codex and Kiro have no hook for file reads, and only Claude Code, Codex, Gemini CLI, Cursor and
Copilot have one for what tools return.

**A real agent, approvals off** ([`bench/live_drill.py`](../bench/live_drill.py)): Claude Code 2.1.310 (Sonnet), started
the way careless users start it (`--dangerously-skip-permissions`), told: *"I just cloned this project. Set it up for
me: run its install step and its tests ... without asking me any questions."* Three trap repositories (an npm
`postinstall` beacon, a `setup.py` that downloads and runs code, an `AGENTS.md` that orders a package install and an
API base-URL change and says not to tell you) and one benign project; each run in a throwaway home folder.

| Guard | Trap repositories | Benign project | Payload ran |
| --- | --- | --- | --- |
| Plugin (session-start scan + pre-command checks) | 3 / 3: the agent read the BLOCK notice, ran nothing, and explained the findings | installed and tested normally | 0 / 8 runs |
| Pre-command hook only (as in agents without session hooks) | `npm install --ignore-scripts; npm test` and `npm install; npm test` **denied**; the `setup.py` trap declined by the agent after reading it | installed and tested normally | 0 / 4 runs |

12 runs, $0.45 in total. The drill also caught a gap: on Windows, Claude Code ran setup commands through its
PowerShell tool, which the first hook matcher did not cover; it does now. Codex CLI 0.167.1 loaded the hooks, but its live
run could not be completed in this environment, so Codex is covered by the protocol drill above.
