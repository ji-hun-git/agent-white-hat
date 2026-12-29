# How it looks, and why

Two things carry the look of agent-white-hat: what the program shows, in a terminal and as a page, and the figures of the README. Both follow
one idea.

The figures, the social card and the plugin icon are drawn by
[`scripts/make_figures.py`](../scripts/make_figures.py) from the files in `bench/results/`: every number in them is
read from a result, never typed. They are HTML and CSS, rendered to PNG at twice their size by headless Chrome or
Edge, in light and dark and in English and Korean.

## The idea: a case file

agent-white-hat's work is evidence: a command an agent was about to run, the file and line that decided it, a count
from a benchmark anyone can rerun. The screens and the figures show that evidence and nothing else. The one bold device is a
highlighter mark on the line that decided an outcome, the way an analyst marks a printed log. The mark is a white hat.

## What the program shows

Somebody who asks "may I use this?" wants three things in this order: the answer, what decided it, and what to do now.
[`outline.py`](../pah/outline.py) puts every report into that order once. [`report.py`](../pah/report.py) (the terminal), [`page.py`](../pah/page.py) (the
browser) and [`ci.py`](../pah/ci.py) (the summary of a pull request) only draw it.

- **The answer first.** One word and one sentence that says what to do, not what was measured. The counts come under it.
- **One rule, one block.** A rule that found something in nine places is explained once and names the places. Code, reason and advice stand together. What does
  not decide is shorter, small things take one line, and `-v` shows all of it.
- **One mark.** Only the line that decided is highlighted, and nothing is when nothing did. Two marks would say that nothing is important.
- **What to do now is a command.** It stands on a line of its own, ready to copy. Whoever made a folder chose its name: one that a shell would run (`a;b`, `$(...)`) is
  quoted, and where no quotes hold it in every shell, `<folder>` stands in its place.
- **In a terminal the next steps come last**, next to where one types. On a page they come right after what decided, since nobody should have to scroll for them.
- **What a stranger wrote looks like a quotation.** It stands behind a bar or in a box, control and invisible characters are spelled out, and long lines are cut. It never sets a
  heading, a color or a link.
- **A question fits into a dialog.** When the guard asks before a step, the agent shows its words next to the command: one line for each thing the step does, and what the answer
  depends on ([`asking.py`](../pah/asking.py)).
- **Color says it a second time.** Verdicts, severities and the mark have one, and each comes with its word. `NO_COLOR` is followed, and a pipe gets none.
- **Lines end where the window does**, at most at 100 columns, counted in columns and not in letters: a Korean letter takes two. A name or a command moves to the next line as a
  whole. In a pipe no line is broken, so that `grep` finds the sentence.
- **Waiting says what for.** After 0.6 seconds one line tells what is being read and how far it is, only for a person at a terminal, and it is gone when the answer comes.
- **The reader's language.** English or Korean, whole screens and not a mixture: a sentence that has no translation stays English to its end. The table is data
  (`pah/data/ko.json`). A test reads every sentence a finding can say, and every phrase that fills a gap in one, out of the code and asks for its Korean, so that a
  new one cannot be forgotten.
- **The reader's clock.** Records keep the time as UTC; a screen shows the time of the computer it stands on.
- **A session is a story.** What was stopped, what was asked and the step it goes back to stand out with their reasons; ordinary steps between them are folded into one line
  that counts them, and open on a click or with `--all` ([`timeline.py`](../pah/timeline.py)). The terminal, `pah live` and the page tell the same story from the same record.
- **A change is shown, then asked about.** Commands that protect you show what they would write and ask, with No as the answer of the Enter key. Commands that take protection
  away never ask: they need `--yes`.
- **Every stop says why.** A screen that shows a step that was held, a tool that waits or a rule that applied names the reason next to it, in the words the person was asked with.
- **Programs read something else.** `--json`, `--sarif`, exit codes and the names of rules do not change with the language, the width or this document.

The page is one file. It holds no script, loads nothing and forbids both by its own policy (`default-src 'none'`), because it quotes files that may have been written to
do harm. It follows the light or dark setting, fits a phone, prints, and names no path as a link: a click must not open the file.

## Tokens

| Role | Light | Dark |
| --- | --- | --- |
| Ink (text, lines, the mark's tile) | `#13213c` | `#e6edf3` |
| Secondary text | `#59636e` | `#9198a1` |
| Hairline | `#d1d9e0` | `#3d444d` |
| Panel (a log or a terminal) | `#f6f8fa` | `#151b23` |
| Marker (evidence only) | `#ffe45e` | `#e8c547` |
| Verdict: pass / caught | `#12805c` | `#1f9a72` |
| Verdict: warn / asked | `#b8800a` | `#c08a10` |
| Verdict: block / denied / missed | `#bb3a32` | `#bb3a32` |
| No answer (neutral) | `#8c959f` | `#6e7681` |

The verdict colors were checked with the dataviz skill's validator against GitHub's page backgrounds (`#ffffff` and
`#0d1117`): lightness band, chroma, color-blind separation of neighbors (worst 9.4 light, 8.8 dark, target 8) and
contrast all pass. A verdict color always comes with its word or icon, never alone. Labels inside a fill are white,
or near-black where white would fall under 4.5:1 (amber in both modes, green in dark mode).

Each figure carries its page's background (white, or GitHub's dark `#0d1117`) with rounded corners. GitHub picks the
light or dark version by the operating system's setting, which can differ from the reader's GitHub theme; a
transparent figure would then put dark ink on a dark page. Where the two agree, the figure blends into the page; where
they do not, it reads as a clean panel. Logs and terminals carry their own panel inside it.

## Type

In the figures: [Instrument Sans](https://github.com/Instrument/instrument-sans) for everything, numbers included, and
[IBM Plex Mono](https://github.com/IBM/plex) only for what is really a command, a path or terminal output. Korean
falls back to the system's Korean face (Malgun Gothic, Apple SD Gothic Neo). Both fonts are in `scripts/fonts/` with
their SIL Open Font License texts. The page uses the fonts of the reader's system, since it loads nothing.

Headlines are set in one color and sentence case; no eyebrow labels, no all-caps labels, no words joined with middle
dots. Large standalone numbers use proportional figures.

## Rules for the figures

- **Evidence over decoration.** If a shape does not carry information, it goes.
- **Numbers only where there is a sequence.** The steps of a chain and the order of the guard's checks are numbered;
  nothing else is.
- **Charts follow the dataviz method:** tall segmented bars for a whole split into parts, labels inside a part only
  when they fit, a legend for every chart with more than one series, hairline rules, no dashed lines.
- **Uncertainty is drawn, not left out.** A rate measured on a sample is a dot with a line across its exact 95%
  interval (a forest plot, as in clinical and machine-learning papers), with the estimate and interval written beside
  it as "91.2% (88.4–93.5)". Sets that were not held out are drawn in the secondary ink and grouped apart. A second
  estimate on the same cases sits just below the first with its own interval, never on top of it.
- **Readable when GitHub shrinks it.** Figures are 960 pixels wide; text that matters is 15 pixels or more.

## The animation

The README opens with a short animation, `docs/media/run-en.gif` and `run-ko.gif`, drawn by
[`scripts/make_demo.py`](../scripts/make_demo.py) in the navy of the social card. It says one thing, "Your AI agent runs code
from strangers. agent-white-hat reads it first.", and proves it with a run recorded by `bench/live_drill.py`. The terminal
lines are the recorded ones, shortened, never invented. The first frame holds the whole claim, because some readers' settings
stop animations. `hero.gif` and `demo.gif` show 0.6.0 and are kept for links from elsewhere.

## Regenerating

```
python scripts/make_figures.py                 # every figure into docs/figures/
python scripts/make_figures.py --only hero     # some of: hero how chain results scan page demo session repos intervals social icon
uv run --with pillow python scripts/make_demo.py   # the animation
```
