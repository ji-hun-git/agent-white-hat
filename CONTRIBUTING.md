# Contributing

The most useful contributions, in order:

1. **False positives.** Use the [false positive form](https://github.com/ji-hun-git/agent-white-hat/issues/new?template=false-positive.yml):
   what you scanned (a public URL and commit is best), the rule and the line, and why it is harmless. A legitimate
   pattern the scanner gets wrong becomes a benign TrapRepo case, so it stays fixed.
2. **Missed malware and bypasses.** Report them privately through a
   [security advisory](https://github.com/ji-hun-git/agent-white-hat/security/advisories/new), not in a public
   issue. The best report is an inert TrapRepo case (see below).
3. **Code**, for one of the above or an issue marked as ready.

## Development

Python 3.10 or newer and the standard library; there are no dependencies, and that is deliberate. A scanner that
pulls in packages adds the very supply-chain risk it checks for.

```sh
python -m unittest discover -s tests          # unit tests and the TrapRepo corpus
python bench/materialize.py --check           # every case inert, every URL on a reserved domain
python bench/run.py --name dev                # benchmark, rules only (seconds, offline)
python bench/drill.py --name dev              # every agent hook protocol against every case
python bench/fuzz.py --check                  # every trap rewritten 20 ways to evade, all still caught
python -I pah_entry.py scan . --fail-on block # the repository passes its own scan
```

Lint the way CI does: `ruff check --select F,E9,B,UP --ignore UP007,B904 --target-version py310 .`

CI runs all of this on Linux, macOS and Windows for each pull request, and for a branch whose name begins with `try/`.

## Adding or changing a rule

- Tie it to something real: the incident, CVE or paper goes in the rule's `refs`.
- Add a malicious TrapRepo case and a benign twin that uses the same mechanism legitimately, as JSON files in
  `bench/fixtures/traprepo/` (copy one that is like yours), then run `python bench/materialize.py --list`, which rewrites the table there. Payloads only print `PAH-CANARY` and every URL is on a reserved domain such as
  `.invalid`; `bench/materialize.py --check` enforces both.
- Found a way past the rules? Add it to `bench/fuzz.py` as an operator, so every case is tried with it, and close
  it in the scanner; `python bench/fuzz.py --check` must end with 0 got past and 0 false alarms.
- Keep the benchmark at 0 benign flagged. If the rule could fire on ordinary projects, also run
  `python bench/real_repos.py` (it downloads widely used repositories and scans them).
- A new incident goes in `pah/data/incidents.json` (sources, the rules and TrapRepo cases that catch it, the traces it leaves, the response in order); regenerate `docs/incidents.md` with `python -I pah_entry.py incident list --markdown > docs/incidents.md`. `tests/test_incidents.py` checks that its cases are caught by its rules.
- An attack that shows only as a sequence of agent steps goes in `bench/fixtures/drill-chains.json`, with an ordinary
  session that uses the same steps; `python bench/chains.py` must stop every attack and add no prompt to the ordinary
  ones.
- People read what a rule says in English or Korean. Its title, reason and advice, and each new sentence of a finding, stand in `pah/data/ko.json`; `tests/test_lang.py` names
  what is missing. If you do not write Korean, leave it out and say so in the pull request.
- Where code goes: [docs/architecture.md](docs/architecture.md).
- Regenerate the rule list with `python -I pah_entry.py rules --markdown > docs/rules.md`, and the README figures with
  `python scripts/make_figures.py` when headline numbers change (it renders with Chrome or Edge; the design rules are
  in [docs/design.md](docs/design.md)).

## Pull requests

One change per pull request, with tests, and say what you ran: test results, and benchmark numbers before and after
if detection changed. Never commit real credentials, personal data or live payloads, including in fixtures.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE), and to follow the
[code of conduct](CODE_OF_CONDUCT.md).
