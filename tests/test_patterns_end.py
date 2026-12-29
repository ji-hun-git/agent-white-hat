"""Every pattern comes to an end. A repetition that can read one piece of text in two ways (`(?:-{1,2}\\w+\\s+)*` takes the second dash of
`--a` for a dash or for a letter of the name) needs twice as long for each piece more: `yarn add --a --a --a …` with thirty options held the
guard for minutes, until the agent gave its hook up and ran the line. So each repetition of each pattern is fed with what it repeats, up to
26 times, then with something it does not expect. The sweep in test_performance.py looks for work that grows with the square of a text."""
from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    try:
        import re._constants as sc
        import re._parser as parser
    except ImportError:  # Python 3.10
        import sre_constants as sc
        import sre_parse as parser

LETTERS = "\\ aA0'\"\n./-_,:;=()[]{}<>$#@!?*+|&%~^`\t\ré가"
RISES = 6  # a text twice as long takes this many times as long: 4 is its square, 8 its cube, and what never ends is far above
REPEATS, LOOKS = (sc.MAX_REPEAT, sc.MIN_REPEAT), (sc.ASSERT, sc.ASSERT_NOT)


def parts(op, av) -> list:
    """The pieces of a pattern inside this one."""
    if op is sc.BRANCH:
        return list(av[1])
    return [av[2]] if op in REPEATS else [av[3]] if op is sc.SUBPATTERN else [av[1]] if op in LOOKS else []


def choices(seq) -> int:
    """How many ways it leaves open at one place: 1 when every text it reads has one length and one reading."""
    most = 1
    for op, av in seq:
        own = len(av[1]) if op is sc.BRANCH else 2 if op in REPEATS and av[0] != av[1] else 1
        most = max(most, own, *(choices(p) for p in parts(op, av)))
    return most


def fits(items, ch: str, flags: int) -> bool:
    hit = False
    cased = (ch, ch.lower(), ch.upper()) if flags & re.I else (ch,)
    for op, av in items:
        if op is sc.LITERAL:
            hit |= chr(av) in cased
        elif op is sc.RANGE:
            hit |= any(len(c) == 1 and av[0] <= ord(c) <= av[1] for c in cased)
        elif op is sc.CATEGORY:
            name = str(av)
            kind = ch.isdigit() if name.endswith("DIGIT") else ch.isspace() if name.endswith("SPACE") else ch.isalnum() or ch == "_"
            hit |= kind != ("_NOT_" in name)
    return hit != any(op is sc.NEGATE for op, _ in items)


def text_for(seq, flags: int, rng, groups: dict, turn: int | None = None) -> str:
    """A text this pattern matches. turn: which one of several ways is taken, instead of any."""
    out = []
    for op, av in seq:
        if op is sc.LITERAL:
            out.append(chr(av))
        elif op is sc.NOT_LITERAL:
            out.append(rng.choice([c for c in LETTERS[:14] if c != chr(av)]))
        elif op is sc.ANY:
            out.append(rng.choice([c for c in LETTERS[:14] if c != "\n" or flags & re.S]))
        elif op is sc.IN:
            out.append(rng.choice([c for c in LETTERS if fits(av, c, flags)][:6] or [chr(next((a[0] if o is sc.RANGE else a for o, a in av if o in (sc.RANGE, sc.LITERAL)), 97))]))
        elif op in REPEATS:
            out += [text_for(av[2], flags, rng, groups, turn) for _ in range(min(av[0] + rng.choice((0, 1, 2)), av[1], 40))]
        elif op is sc.SUBPATTERN:
            groups[av[0]] = text_for(av[3], flags | av[1] & ~av[2], rng, groups, turn)
            out.append(groups[av[0]])
        elif op is sc.BRANCH:
            out.append(text_for(rng.choice(av[1]) if turn is None else av[1][turn % len(av[1])], flags, rng, groups, turn))
        elif op is sc.GROUPREF:
            out.append(groups.get(av, ""))
        elif op is sc.GROUPREF_EXISTS:
            out.append(text_for((av[1] if groups.get(av[0]) else av[2]) or [], flags, rng, groups, turn))
    return "".join(out)


def repetitions(seq, flags: int, rng, before: str, groups: dict):
    """(a text that leads up to it, what it repeats, flags, groups so far) of each repetition that leaves a choice."""
    for op, av in seq:
        if op in REPEATS and av[1] > 2 and choices(av[2]) > 1:
            yield before, av[2], flags, dict(groups)
        if op not in LOOKS or av[0] > 0:  # not what stands before a place
            for part in parts(op, av):
                yield from repetitions(part, flags | av[1] & ~av[2] if op is sc.SUBPATTERN else flags, rng, before, groups)
        before += text_for([(op, av)], flags, rng, groups)


def seconds(use, text: str) -> float:
    started = time.perf_counter()
    use(text)
    return time.perf_counter() - started


def endless(rx: re.Pattern, whole: bool = False, tries: int = 4, seed: str = "") -> str:
    """A short text this pattern needs very long for, or "". whole: it has to fit a text from end to end."""
    rng, use = random.Random(rx.pattern + seed), rx.fullmatch if whole else rx.search
    tree = parser.parse(rx.pattern, rx.flags)
    ways = [min(choices(body), 40) for _, body, _, _ in repetitions(tree, rx.flags, rng, "", {})]
    for turn in range(tries + 2 * max(ways, default=-tries)):
        for n, (before, body, flags, groups) in enumerate(repetitions(tree, rx.flags, rng, "", {})):
            if turn >= tries + 2 * ways[n]:
                continue
            each = turn // 2 if turn < 2 * ways[n] else None  # first each way in turn, twice, then any one or two of them
            piece = "".join(text_for(body, flags, rng, groups, each) for _ in range(1 if each is not None else rng.choice((1, 1, 2))))[:80]
            for end in ("", "\x00", "!\n") if piece else ():
                for count in range(2, 28, 2):
                    if seconds(use, before + piece * count + end) > 0.05:
                        half, full = (min(seconds(use, before + piece * c + end) for _ in range(3)) for c in (count // 2, count))
                        if full > 0.03 and full > RISES * half:
                            return f"{before!r} + {piece!r} * {count} + {end!r}"
                        break
    return ""


def used_whole(where: tuple, how: str) -> bool:
    if how:
        return how == "fullmatch"
    path = ROOT.joinpath(*where[0].split("."))
    source = path.with_suffix(".py") if path.with_suffix(".py").is_file() else path / "__init__.py"
    return f"{where[1]}.fullmatch(" in source.read_text(encoding="utf-8")


def share(part: int, of: int, tries: int = 4, seed: str = "") -> list[str]:
    """How many patterns there are, and what was found in one share of them."""
    from test_performance import module_patterns, patterns_in_functions

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        every = [(w, "", rx) for w, rx in module_patterns()] + [(w, how, rx) for w, how, rx in patterns_in_functions()]
    slow = []
    for where, how, rx in sorted(every, key=lambda x: (str(x[0]), x[2].pattern))[part::of]:
        for whole in (False, True) if used_whole(where, how) else (False,):
            if text := endless(rx, whole, tries, seed):
                slow.append(f"{where}{' as a whole' if whole else ''}: {text}: {rx.pattern[:200]}")
    return [f"{len(every)}", *slow]


class EveryPatternEnds(unittest.TestCase):
    maxDiff = None

    def test_no_piece_is_read_in_two_ways(self):
        of = min(6, os.cpu_count() or 1)
        running = [subprocess.Popen([sys.executable, "-X", "utf8", "-I", __file__, "--part", str(n), str(of)], stdout=subprocess.PIPE, text=True, encoding="utf-8") for n in range(of)]
        said = [json.loads(p.communicate()[0]) for p in running]
        self.assertGreater(int(said[0][0]), 5000)  # what there is to look at was found
        self.assertEqual([line for one in said for line in one[1:]], [])

    def test_the_ones_there_were_are_found(self):
        """As they stood in 0.8.0: options with one dash or two, a value that may hold the comma after it, a class that takes the escape too."""
        for source, whole in ((r"\byarn\s+(?:global\s+)?add\s+(?:-{1,2}[\w-]+\s+)*(?!-)[@\w./-]+", False),
                              (r"\bgit\b(?:\s+(?:-[Cc]\s+(?:\"[^\"\n]*\"|'[^'\n]*'|\S+)|--?[\w-]+(?:=\S+)?))*\s+push\b", False),
                              (r"\[(?:\\.|[^\]])*\]", False),
                              (r"do shell script\s{1,5}([\"'])((?:\\.|(?!\1).){1,2000})\1", False),
                              (r"\A\s*(?:(?:import[^;\n]{0,300}|['\"]use \w+['\"])(?:\s*;)?\s*)+\Z", False),
                              (r"\s?(?:(?:'[^'\n]{0,200}'|\d+|[A-Z][A-Z0-9_]*)\s?,?\s?)*", True),
                              (r"\A\s{0,40}(?:(?:--[^\n]{0,300}\n|/\*.{0,600}?\*/)\s{0,40}){0,8}(?:drop|truncate)\b", False)):
            with self.subTest(source):
                self.assertTrue(endless(re.compile(source, re.S), whole, tries=12))
        for source in (r"\byarn\s+(?:global\s+)?add\s+(?:-[\w-]+\s+)*(?!-)[@\w./-]+", r"\[(?:\\.|[^\]\\])*\]", r"(?:\s*\w+\s*,)*x"):
            with self.subTest(source):
                self.assertEqual(endless(re.compile(source), tries=12), "")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--part"]:  # which, of how many, and for a closer look: tries, seed
        print(json.dumps(share(int(sys.argv[2]), int(sys.argv[3]), int((sys.argv[4:] or [4])[0]), "".join(sys.argv[5:6]))))
    else:
        unittest.main()
