"""The faster way to look for a pattern finds what the pattern itself finds."""
from __future__ import annotations

import ast
import importlib
import os
import pkgutil
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)

try:
    from re import _constants as sre
    from re import _parser as parser
except ImportError:  # Python 3.10
    import sre_constants as sre
    import sre_parse as parser

import pah  # noqa: E402
import pah.surfaces  # noqa: E402
from pah import deceit, deeds  # noqa: E402
from pah.lazyre import Lazy, at_words, lazy, words  # noqa: E402
from pah.needed import Needed, needed, plain, words_of  # noqa: E402
from pah.patterns import COMMAND_PATTERNS  # noqa: E402


def _member(items, first: str = "") -> str:
    """A letter that a set like [\\w./-] takes, and which to try first."""
    refused = items and items[0][0] is sre.NEGATE
    for letter in first + "a1 /.-_\"'=:\n;~":
        inside = False
        for op, value in items:
            inside |= op is sre.LITERAL and chr(value) == letter or op is sre.RANGE and value[0] <= ord(letter) <= value[1] or op is sre.CATEGORY and bool(re.match(
                {sre.CATEGORY_SPACE: r"\s", sre.CATEGORY_NOT_SPACE: r"\S", sre.CATEGORY_WORD: r"\w", sre.CATEGORY_NOT_WORD: r"\W", sre.CATEGORY_DIGIT: r"\d", sre.CATEGORY_NOT_DIGIT: r"\D"}[value], letter))
        if inside != bool(refused):
            return letter
    return next((chr(value if op is sre.LITERAL else value[0]) for op, value in items if op in (sre.LITERAL, sre.RANGE)), "a")


def examples(tree, more: bool, limit: int = 400, first: str = "") -> list[str]:
    """Short texts a pattern matches: every branch once, repeated parts as seldom as they may be, or once more."""
    out = [""]
    for op, value in tree:
        if op is sre.LITERAL:
            parts = [chr(value)]
        elif op in (sre.NOT_LITERAL, sre.ANY):
            parts = ["x"]
        elif op is sre.IN:
            parts = [_member(value, first)]
        elif op is sre.BRANCH:
            parts = [text for branch in value[1] for text in examples(branch, more, limit, first)]
        elif op is sre.SUBPATTERN:
            parts = examples(value[3], more, limit, first)
        elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            low, high, inner = value
            times = min(int(high), low + (1 if more else 0))
            parts = [text * times for text in examples(inner, more, limit, first)] if times else [""]
        else:  # anchors, look-arounds
            parts = [""]
        parts = list(dict.fromkeys(parts))
        out = [a + b for a in out for b in parts] if len(out) * len(parts) <= limit else [a + parts[i % len(parts)] for i, a in enumerate(out * (len(parts) // len(out) + 1))]
    return list(dict.fromkeys(out))


class NeededWords(unittest.TestCase):
    def test_every_match_holds_one_of_the_words(self):
        """pah/needed.py takes the words from the pattern itself; whatever the pattern matches has to hold one, in any case and spelling."""
        seen, tries = set(), 0
        for info in pkgutil.walk_packages(pah.__path__, "pah."):
            if info.name.endswith("__main__"):
                continue
            for name, x in vars(importlib.import_module(info.name)).items():
                if not isinstance(x, Needed) or x.pattern in seen:
                    continue
                seen.add(x.pattern)
                needs = words_of(x.pattern, x.flags)
                for text in {t for more in (False, True) for t in examples(parser.parse(x.pattern, x.flags & ~re.U), more, 200)} if needs else ():
                    for said in (text, text.upper(), text.replace("s", "\u017f").replace("k", "\u212a")):
                        tries += 1
                        if x.whole.search(said):
                            self.assertTrue(any(w in plain(said) for w in needs), (info.name, name, said[:100], needs[:5]))
        self.assertGreater(len(seen), 200)
        self.assertGreater(tries, 20_000)

    def test_a_match_knows_its_pattern_by_its_text(self):
        """m.re is the compiled pattern and never the object around it, so `m.re is NAME` says no each time."""
        for path in (ROOT / "pah").rglob("*.py"):
            for name in re.findall(r"\.re\s+is\s+(?:not\s+)?(\w+)", path.read_text(encoding="utf-8")):
                module = importlib.import_module(".".join(path.relative_to(ROOT).with_suffix("").parts))
                self.assertIsInstance(getattr(module, name), re.Pattern, f"{path.name}: {name}")

    def test_the_re_module_is_given_text_or_its_own_patterns(self):
        """re.sub(NAME, ...) refuses the object around a pattern, and only when the line is reached: NAME.sub(...) takes both."""
        asked = 0
        for path in (ROOT / "pah").rglob("*.py"):
            calls = [n for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Name)
                     and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == "re"]
            if not calls or path.stem == "__main__":
                continue
            module = importlib.import_module(".".join(path.relative_to(ROOT).with_suffix("").parts))
            for call in calls:
                asked += 1
                self.assertNotIsInstance(getattr(module, call.args[0].id, None), (Lazy, Needed), f"{path.name}:{call.lineno}")
        self.assertGreater(asked, 5)

    def test_a_search_finds_the_same_before_and_after_the_words_are_known(self):
        gated = needed(re.compile(r"\b(?:send|upload)\w*\s+(?:the\s+)?keys?\b", re.I))
        texts = ["Send the key", "uploads keys", "\u017fend the \u212aey", "nothing here", "SENDING KEYS now", ""]
        first = [bool(gated.search(t)) for t in texts]
        for _ in range(400):
            gated.search("nothing here")
        self.assertEqual([bool(gated.search(t)) for t in texts], first)
        self.assertEqual(first, [bool(gated.whole.search(t)) for t in texts])


class KindsOfOrders(unittest.TestCase):
    """An order of a kind is looked for only in a sentence that holds one of the kind's words. So a word left out of a table is an order that is
    never found; each pattern shows here, with sentences made from it, that its table is complete."""

    # what these look for counts only beside something else, which holds the word: an address, the name of a key
    ELSEWHERE = frozenset(("_NEIGHBOURS", "_READ_THEM", "_HAS_THE_WORD"))

    def test_no_word_is_missing(self):
        shown = 0
        for module, table in ((deeds, deeds.NEEDS), (deceit, deceit._WORDS)):
            source = Path(module.__file__).read_text(encoding="utf-8")
            pairs = set(re.findall(r'said\("(\w+)", (_\w+)\)', source))
            self.assertGreater(len(pairs), 15)
            if module is deceit:  # looked for in another way than the rest
                pairs |= {("lifts", "_LIFTS"), ("spreads", "_SPREADS"), ("spreads", "_IN_EVERYTHING"), ("spreads", "_INTO_THE_NEW")}
            for kind, name in sorted(pairs):
                pattern = getattr(module, name)
                words_given = words_of(pattern.whole.pattern, pattern.whole.flags)
                if name in self.ELSEWHERE or words_given and all(any(y in x for y in table[kind]) for x in words_given):
                    continue
                for more in (False, True):
                    for example in examples(parser.parse(pattern.whole.pattern, pattern.whole.flags & ~re.U), more, 2000, " "):
                        if m := pattern.whole.search(example):
                            shown += 1
                            said = " ".join(m.group().lower().split())
                            self.assertTrue(any(word in said for word in table[kind]), (kind, name, said))
        self.assertGreater(shown, 5_000)


class StartWords(unittest.TestCase):
    def patterns(self) -> list[tuple[str, Lazy]]:
        found = {}
        for package in (pah, pah.surfaces):
            for module in pkgutil.iter_modules(package.__path__, package.__name__ + "."):
                if not module.name.endswith("__main__"):
                    found.update({id(v): (f"{module.name}.{k}", v) for k, v in vars(importlib.import_module(module.name)).items() if isinstance(v, Lazy) and v._starts})
        found.update({id(p.regex): (p.message, p.regex) for p in COMMAND_PATTERNS if p.regex._starts})
        return list(found.values())

    def test_every_branch_of_a_pattern_is_found_by_its_words(self):
        patterns = self.patterns()
        self.assertGreater(len(patterns), 15)
        for name, pattern in patterns:
            tried = 0
            tree = parser.parse(pattern._source, pattern._flags)
            for more in (False, True):
                for example in examples(tree, more):
                    for text in (f"\n{example}\n", f" {example} ;", f"\"{example}\" ", example.upper()):
                        self.assertTrue(pattern.pattern)  # compiles it
                        expected = [m.span() for m in pattern.whole.finditer(text)]
                        tried += bool(expected)
                        self.assertEqual(expected, [m.span() for m in at_words(pattern.whole, text, pattern._starts)], f"{name}: {text!r}")
            self.assertGreater(tried, 3, f"{name}: no example matched")

    def test_places_that_overlap(self):
        pattern = lazy(r"[a-z]{0,3}(?:curl|get)\s\S|x{2}", re.I, starts=words("curl", "get", back=3) | words("xx"))
        long = "xx curl a xxabcurl bxxget cXXcurl dcurl e " * 100
        self.assertEqual([m.span() for m in re.finditer(pattern.pattern, long, re.I)], [m.span() for m in pattern.finditer(long)])
        self.assertEqual(pattern.search(long).span(), (0, 2))

    def test_letters_that_grow_when_made_small(self):
        pattern = lazy(r"curl\s\S+", re.I, starts=words("curl"))
        self.assertEqual([m.group() for m in pattern.finditer("\u0130" * 3000 + " CURL http")], ["CURL http"])


if __name__ == "__main__":
    unittest.main()
