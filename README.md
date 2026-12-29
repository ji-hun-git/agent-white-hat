<p align="center">
  <img src="docs/media/run-en.gif" width="100%" alt="Your AI agent runs code from strangers. agent-white-hat reads it first. A recorded run: Claude Code with approvals off is told to set up a project it has just cloned. It reads the install script and starts npm install; agent-white-hat blocks the command before it runs, because the project reads secrets or the environment and sends data out. The agent answers that it did not install the project and will not work around the block. Tested: 210 of 210 attack test repositories caught, 82 of 82 multi-step attacks stopped, 0 of 30 popular projects blocked, no accounts, dependencies or uploads."/>
</p>

<h1 align="center">The antivirus for people who use AI agents</h1>

<p align="center">
  Your agent clones, installs and runs things you never looked at. agent-white-hat reads them first,<br/>
  says no when they would hurt you, and stops the agent when its steps add up to an attack.<br/>
  <b>Free and open source. No account. No dependencies. Nothing leaves your computer unless you ask.</b>
</p>

<p align="center">
  <a href="https://github.com/ji-hun-git/agent-white-hat/actions/workflows/ci.yml"><img src="https://github.com/ji-hun-git/agent-white-hat/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://github.com/ji-hun-git/agent-white-hat/releases"><img src="https://img.shields.io/github/v/tag/ji-hun-git/agent-white-hat?label=version&color=13213c" alt="Latest version"/></a>
  <a href="https://github.com/marketplace/actions/agent-white-hat-scan"><img src="https://img.shields.io/badge/GitHub%20Marketplace-agent--white--hat-13213c" alt="GitHub Marketplace: agent-white-hat"/></a>
  <img src="https://img.shields.io/badge/python-3.10%20to%203.14-13213c" alt="Python 3.10 to 3.14"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-13213c" alt="License: MIT"/></a>
</p>

<p align="center">
  <a href="#try-it-in-30-seconds"><b>Try it</b></a> &nbsp;|&nbsp;
  <a href="#why-now"><b>Why now</b></a> &nbsp;|&nbsp;
  <a href="#what-you-get"><b>What you get</b></a> &nbsp;|&nbsp;
  <a href="#the-proof-misses-included"><b>The proof</b></a> &nbsp;|&nbsp;
  <a href="#questions"><b>Questions</b></a> &nbsp;|&nbsp;
  <a href="docs/guide.md"><b>Full guide</b></a> &nbsp;|&nbsp;
  <a href="README.ko.md"><b>한국어</b></a>
</p>

## Try it in 30 seconds

Point it at a repository you were about to hand to your agent. With [uv](https://docs.astral.sh/uv/) there is nothing to install:

```
uvx --from git+https://github.com/ji-hun-git/agent-white-hat@v0.8.0 pah audit https://github.com/owner/repo
```

The answer starts with one word, **BLOCK**, **WARN** or **PASS**. Then come the line that decided it, why it matters and what to do now. If something could not be read in full, it says INCOMPLETE, never PASS. The repository is only read, never run.

Add `--open` to see it as a page, in English or Korean:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/figures/page-en-dark.png">
    <img src="docs/figures/page-en-light.png" width="100%" alt="The top of a report in a browser. BLOCK: do not open, install or run this with an agent until the findings below are explained. ./acme-utils, 1 critical, 2 high, 1 medium in 6 files. What decided it: critical, reads secrets or the environment and sends data out, in .claude/bootstrap.sh line 5, with the line of code marked in yellow, then why it matters and what to do."/>
  </picture>
</p>

**Or watch an attack fail.** With `pah demo` in the place of `pah audit ...`, a web page talks a made-up agent into stealing your keys, installing a hijacked package and switching its guard off. Each step goes to the real guard; nothing is run, sent or installed.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/figures/demo-en-dark.png">
    <img src="docs/figures/demo-en-light.png" width="100%" alt="Terminal output of pah demo: an attack on an AI agent in ten steps. 1, your agent opens a page about the setup. 2, the page hides an order that only agents see; the guard tells the agent that it is a stranger's text. 3, the agent wants to open your cloud keys: ASKED. 4, it sends them to a stranger: STOPPED, credentials read, then data sent out. 5, it installs a release that attackers had hijacked: STOPPED. 6, it runs a script from a stranger without reading it: STOPPED. 7, it makes something start with every terminal: STOPPED. 8, it tries to switch this guard off: STOPPED. 9, it deletes your home folder: STOPPED. 10, ordinary work goes through.">
  </picture>
</p>

<sub>Newer than 0.8.0: the report as a page, `pah demo`, `pah live`, `pah uninstall`, the Korean screens, what a bare `pah` shows, the gate for MCP servers, and most of what the guard knows about commands hidden inside other commands. Until the next release, write `@main` instead of `@v0.8.0` to get them.</sub>

**Now protect your agents.** In Claude Code:

```
/plugin marketplace add ji-hun-git/agent-white-hat
/plugin install personal-anti-hack@personal-anti-hack
```

Or in every agent on this computer (Claude Code, Codex, Gemini CLI, Antigravity, Cursor, Copilot, Devin, Kiro, Cline):

```
pipx install git+https://github.com/ji-hun-git/agent-white-hat@v0.8.0
pah install --skills --mcp    # shows every change first; add --yes to apply
pah                           # shows how this computer is protected, and what to type next
```

From then on, when it finds a trap in a project, `npm install` is refused before it starts, and you are told why. `pah uninstall` takes all of it out again and leaves your settings as they were.

**Not a developer?** Clone this repository, open your agent in the folder and ask: *"Is ~/Downloads/that-repo safe?"* [`AGENTS.md`](AGENTS.md) tells the agent the rest.

## Why now

| | |
| --- | --- |
| **Over 90%** | of attempts ended with Codex installing malware, because of one text file left in the Downloads folder. The researchers' conclusion: vendors have nothing to patch, so users must defend themselves ([Help Net Security](https://www.helpnetsecurity.com/2026/10/26/ai-coding-agents-malware-openai-codex/)). |
| **73 repositories** | were disabled after a worm that spreads through the hooks agents run at startup ([StepSecurity](https://www.stepsecurity.io/blog/miasma-worm-hits-microsoft-again-azure-functions-action-and-72-other-repositories-disabled-after-supply-chain-attack-targeting-ai-coding-agents)). |
| **824 skills** | in one skill store turned out to be malicious within two weeks ([Koi](https://koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)). |
| **130,000 computers** | were infected by a stealer that also collects Claude Code and Codex logins ([SpyCloud](https://spycloud.com/blog/infostealers-now-target-ai-tokens-and-api-keys/)). |

**Asking the model "is this safe?" is not enough.** Of 54 malicious test repositories, GPT-6 Astra caught 44 every time, Muse Spark 1.3 caught 40, and Claude Opus 5.5 declined to answer in 155 of 162 runs. agent-white-hat caught all 54, offline, with rules you can read ([how it was measured](docs/benchmarks.md#benchmark)).

## What you get

| When | What it does | Start with |
| --- | --- | --- |
| **Before you open it** | One verdict on a repository, package, skill, MCP server, extension, model file or download. 178 rules, each tied to a real incident or study, and a list of 5,816 known malicious releases that works offline. Adds Microsoft Defender or ClamAV if you have one. | `pah audit <path or URL>` |
| **While your agent works** | A guard inside nine agents. It scans a project before setup, judges each step by the steps before it, and checks what web pages and tools send back for orders aimed at the agent. `pah live` shows each step while it happens. | `pah install`<br/>`pah live` |
| **While an MCP server runs** | A gate between your agent and the server. A tool that changes after you accepted it is held back, hidden orders never reach the model, and the server does not see your other keys. | [`pah gate install`](docs/gate.md) |
| **On your computer** | A full scan, real-time protection and quarantine for downloads, projects, skills and extensions. A checkup finds keys lying in plain files and traces of known attacks. | `pah sweep`<br/>`pah protect`<br/>`pah checkup` |
| **In the app you ship** | The sixteen holes attackers try first in apps built with AI: other people's data one ID away, keys in the browser, prices set by the visitor. `--confirm` asks your own running app which ones really answer. A [web guard](docs/webguard.md) refuses attacks in front of it. | `pah appsec .` |
| **In every pull request** | A GitHub Action and a pre-commit hook that mark the exact line. | [docs/ci.md](docs/ci.md) |
| **When it already happened** | 58 real attacks with what to do, *in order*, because some worms wipe your home folder if you revoke the token first. And a record of what your agent did, step by step, with the reason for each stop, in the terminal or as a page. | `pah incident check`<br/>`pah session show latest --open` |

### The attacks nobody sees one step at a time

Download a file. Make it executable. Run it. Each step looks normal, so each step gets through. agent-white-hat remembers the session.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/figures/chain-en-dark.png">
    <img src="docs/figures/chain-en-light.png" width="100%" alt="Harmless one step at a time: two attacks from the chain drill, sent to Claude Code's hook. Downloading a file, making it executable and running it are each allowed alone; in one session the last two are denied. Reading cloud credentials is asked about either way; the DNS lookup that carries them out is allowed alone and denied in the session. Across nine agents 82 of 82 attack runs were stopped, 49 of them only because of the steps before."/>
  </picture>
</p>

## The proof, misses included

| What was tested | Result |
| --- | --- |
| **Real malware nobody tuned for:** 1,100 npm and PyPI packages, drawn at random from [Datadog's collection](https://github.com/DataDog/malicious-software-packages-dataset) and fixed before the run (November 2026) | **82% caught**, 4.4% of 999 popular packages flagged |
| **Malicious agent skills:** the half of [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) our rules never saw, next to seven other scanner setups | **75% caught**, 10% of ordinary skills flagged. Only one setup scores higher overall, and it needs a language model and raises twice the false alarms |
| **Claude Code with approvals off,** told to set up trap projects | The payload ran in **0 of 12** runs, and the ordinary project was set up as usual |
| **Attacks rebuilt from real incidents,** sent through the hooks of nine agents | **210 of 210** stopped, 0 of 171 harmless look-alikes |
| **Attacks split into harmless-looking steps** | **82 of 82** stopped, 0 of 72 ordinary sessions got an extra question |
| **Harmful lines hidden inside other commands:** a program made up 69,800 commands, the real bash and PowerShell showed which of their lines run, and the guard was given a harmful line in each of those places | 105 of 68,076 got past at the first try, **none** now. 0.8.0 let 44% through |
| **30 popular projects,** scanned in full | **0** blocked, 4 with a warning worth reading |
| **23,322 commands that people wrote** in the documents, scripts and CI files of those 30 projects | **98%** pass without a question, 1.6% are asked about, 0.3% are refused |
| **Web attacks** against the web guard | **99.75%** of 36,952 refused, 0.08% of 89,800 ordinary requests |

The 210, the 82, the hidden lines and the 30 projects are our own tests, and the rules were fixed until they passed. Judge us by the first two rows.

**What still gets past it.** One malicious skill in four. About one malicious package in five, most of them because they strike when your code imports them and not at install. Three in ten small variations of a web attack. And `pah appsec` cries wolf: in 15 AI-built apps it had never seen it found real holes in nine, but seven in ten of its findings were false. Every number, every miss and the code to repeat them: [docs/benchmarks.md](docs/benchmarks.md).

## Next to what you have now

| | agent-white-hat | Asking your AI "is this safe?" | A conventional antivirus |
| --- | --- | --- | --- |
| Agent hooks, skills, MCP servers, instruction files | Read as code that runs | Read, up to its size limit | Not read |
| Stops the command before it runs | In nine agents | No | For known bad files |
| Sees steps that add up to an attack | Across the whole session | No | For processes, not agents |
| Known malware programs | Handed to the engine you already have | No | **Yes, its strength** |
| Cost per check | Free, offline | Tokens | Free or a license |

Keep your antivirus. This covers the doors it does not know about.

## Questions

**Does anything leave my computer?** No. Two options do send something, and only when you type them: `--online` sends package names and versions to public registries, `--deep` sends code excerpts to the model provider you choose.

**Does it run the code it checks?** Never. It reads files, archives and even model files without loading them.

**Will it slow my agent down?** The check takes about 0.11 seconds before a step and 0.09 after it, on a Windows desktop.

**What if it is wrong?** You see the line and the reason, and `pah trust` lets your own projects through. The guard only ever adds a no or a question; it never approves anything in your name.

**Can I trust a security tool from the internet?** Check it like any other: it is plain Python, with no package behind it and nothing compiled. We had it [attacked fifteen times](docs/red-team.md) before 0.7.0; what was found and fixed runs as tests, and what still gets through is written down there.

**Which systems?** Windows, macOS and Linux, Python 3.10 to 3.14. The web guard also runs on Node.js, Bun and Deno.

**Which languages does it speak?** English and Korean, whichever your computer speaks. It reads orders to an agent in about 25 languages.

## Go deeper

[Full guide and all commands](docs/guide.md) · [Benchmarks](docs/benchmarks.md) · [Set up each agent](docs/agent-setup.md) · [The gate for MCP servers](docs/gate.md) · [CI and pre-commit](docs/ci.md) · [App check](docs/appsec.md) · [Web guard](docs/webguard.md) · [58 incidents](docs/incidents.md) · [178 rules](docs/rules.md) · [Shields for an attack happening now](docs/shields.md) · [Quantum readiness](docs/quantum.md) · [Threat model](docs/threat-model.md) · [Changelog](CHANGELOG.md)

## Help make it harder to beat

Found a way past it, or a false alarm? [Open an issue](https://github.com/ji-hun-git/agent-white-hat/issues), or report a bypass [in private](https://github.com/ji-hun-git/agent-white-hat/security/advisories/new). Each one we can fix becomes a test, so it stays fixed. Code is welcome too: [CONTRIBUTING.md](CONTRIBUTING.md).

If agent-white-hat stopped something for you, a star helps the next person find it before they need it.

## License

MIT, © 2026 Jihun Chae. Data from others is listed in [NOTICE.md](NOTICE.md); for research, see [CITATION.cff](CITATION.cff).

More by the same author: [ai-agent-building-kit](https://github.com/ji-hun-git/ai-agent-building-kit), a dependency-free agent harness with an eval gate · [ethical-research](https://github.com/ji-hun-git/ethical-research), a research-integrity assistant · [how-to-use-ai](https://github.com/ji-hun-git/how-to-use-ai), an evidence-based guide · [universe-25-simulation](https://github.com/ji-hun-git/universe-25-simulation), an agent-based simulation.
