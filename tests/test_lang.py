"""The Korean of the reports: every rule, every incident and every sentence of a finding has it, and nothing a person has to type, look up
or compare is lost on the way."""
import ast
import itertools
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pah import incidents, lang, session  # noqa: E402
from pah.model import RULES  # noqa: E402

HANGUL = re.compile("[가-힣]")
DATA = ROOT / "pah" / "data"


def kept(text: str) -> set[str]:
    """What must read the same in every language: numbers, CVE names, commands, paths, options and names written in mixed case."""
    out = set(re.findall(r"CVE-\d{4}-\d+", text)) | set(re.findall(r"`([^`]+)`", text))
    bare = re.sub(r"`[^`]+`|CVE-\d{4}-\d+", " ", text)
    out |= set(re.findall(r"\d[\d,]*(?:\.\d+)*", bare))
    out |= {w.strip(".,;:()\"'") for w in re.findall(r"(?<![\w-])(?:[A-Z][a-z]+[A-Z]\w*|[a-z]+[A-Z]\w+|\w*[_/$@~]\w[\w./@~-]*|--?[a-z][\w-]+|\.\w[\w.-]+)", bare)}
    return {x for x in out if len(x) > 1 or x.isdigit()}


def lost(english: str, korean: str) -> list[str]:
    return sorted(x for x in kept(english) if x not in korean and x.replace(",", "") not in korean.replace(",", ""))


class RuleTexts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from pah.model import every_rule

        every_rule()
        cls.there = json.loads((DATA / "ko.json").read_text(encoding="utf-8"))

    def test_every_rule_has_korean_and_no_rule_is_left_over(self):
        self.assertEqual(set(self.there["rules"]), set(RULES))
        for ident, meta in RULES.items():
            for part in ("title", "why", "fix"):
                said = self.there["rules"][ident].get(part, "")
                self.assertEqual(bool(getattr(meta, part)), bool(said), (ident, part))
                self.assertTrue(not said or HANGUL.search(said), (ident, part, said))

    def test_commands_in_a_rule_are_the_same(self):
        for ident, meta in RULES.items():
            for part in ("why", "fix"):
                said = self.there["rules"][ident].get(part, "")
                for command in re.findall(r"`([^`]+)`", getattr(meta, part)):
                    self.assertIn(command, said, (ident, part))
                self.assertEqual(set(re.findall(r"CVE-\d{4}-\d+", getattr(meta, part))), set(re.findall(r"CVE-\d{4}-\d+", said)), (ident, part))

    def test_the_gaps_of_a_sentence_are_all_filled(self):
        for english, korean in self.there["messages"].items():
            gaps = re.findall(r"\{\}", english)
            used = {int(n) for n in re.findall(r"\{(\d)/?\}", korean)}
            self.assertTrue(used <= set(range(1, len(gaps) + 1)), (english, korean))
            self.assertEqual(sorted(re.findall(r"\{\*+\}", english)), sorted(re.findall(r"\{\*+\}", korean)), (english, korean))

    def test_the_sentences_are_still_ones_the_code_says(self):
        """A sentence reworded in the code falls back to English, and its old Korean stays behind unnoticed."""
        said = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "pah").rglob("*.py")) + (DATA / "incidents.json").read_text(encoding="utf-8")
        said = re.sub(r"\"\s*\n\s*f?\"|'\s*\n\s*f?'", "", said.replace('\\"', '"').replace("\\'", "'"))
        gone = []
        for english in self.there["messages"]:
            piece = max(re.split(r"\{\**\}", english), key=len).strip()
            windows = [piece] if len(piece) <= 16 else [piece[at:at + 16] for at in range(0, len(piece) - 15)]
            if len(piece) > 5 and not any(w in said for w in windows):
                gone.append(english)
        # a few begin with a name the code puts there ("Claude Code pre-approves"): each of their words must be in the code
        low = said.lower()
        self.assertLess(len(gone), 60)
        self.assertEqual([x for x in gone if any(w.lower() not in low for w in re.findall(r"[a-z]{3,}", re.sub(r"\{\**\}", " ", x)))], [])


class WhatWentWrong(unittest.TestCase):
    """The sentences behind "pah:"."""
    @staticmethod
    def raised(file: str, kinds: tuple[str, ...]) -> list[str]:
        """The sentences a module raises, with a word where something is filled in."""
        out = []
        for node in ast.walk(ast.parse((ROOT / "pah" / file).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and node.exc.args and getattr(node.exc.func, "attr", getattr(node.exc.func, "id", "")) in kinds:
                said = node.exc.args[0]
                if isinstance(said, ast.Constant):
                    out.append(said.value)
                elif isinstance(said, ast.JoinedStr):
                    out.append("".join(v.value if isinstance(v, ast.Constant) else "NAME" for v in said.values))
        return out

    def test_every_mistake_a_person_can_make_is_told_in_korean(self):
        there = {f: self.raised(f, ("ShieldError", "RuntimeError", "NotLocal", "ConnectionError", "GateError", "NoAnswer")) for f in
                 ("cli.py", "confirm.py", "gatesetup.py", "guard.py", "ledger.py", "pqserver.py", "review.py", "scan.py", "shields.py")}
        self.assertTrue(all(there.values()), there)
        english = [(f, x) for f, some in there.items() for x in some if not HANGUL.search(lang.of_message(x, "ko"))]
        self.assertEqual(english, [])
        self.assertGreater(sum(map(len, there.values())), 60)


    def test_what_is_wrong_with_the_guards_own_records_is_told_in_korean(self):
        """The problems that `pah log verify` and `pah shield list` name: read out of the functions that find them."""
        from pah import ledger, shields

        said = []
        for module, names in ((ledger, ("verify", "drift")), (shields, ("drift",))):
            tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
            for function in [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]:
                for n in ast.walk(function):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "append" and getattr(n.func.value, "id", "") == "problems":
                        said += WhatWasFound().says(n.args[0], {})
                    elif isinstance(n, ast.AugAssign) and getattr(n.target, "id", "") == "problems":
                        said += WhatWasFound().says(n.value.elt, {})
        self.assertGreater(len(said), 18)
        self.assertEqual([x for x in said if not WhatWasFound().has_korean(x)], [])

    def test_what_a_sweep_could_not_do_is_told_in_korean(self):
        from pah import protect

        tree = ast.parse(Path(protect.__file__).read_text(encoding="utf-8"))
        said = [protect.TOO_LARGE]
        for n in ast.walk(tree):
            notes = [k.value for k in n.keywords if k.arg == "note"] if isinstance(n, ast.Call) else []
            notes += [n.args[0]] if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "append" and getattr(n.func.value, "attr", "") == "left" else []
            notes += list(getattr(n.value, "elts", ())) if isinstance(n, ast.Assign) and any(getattr(t, "attr", "") == "note" for x in n.targets for t in getattr(x, "elts", (x,))) else []
            said += [x for note in notes for x in WhatWasFound().says(note.value if isinstance(note, ast.Subscript) else note, {}) if len(re.findall("[a-z]{2,}", x)) > 1]
        self.assertGreater(len(said), 5)
        self.assertEqual([x for x in said if not WhatWasFound().has_korean(x)], [])

    def test_every_place_that_is_watched_has_a_korean_name(self):
        from pah import watch

        places = [label for label, _ in (*watch.locations(), *watch.watched_dirs())]
        self.assertGreater(len(places), 50)
        self.assertEqual([x for x in places if " " in x and not HANGUL.search(lang.of_message(x, "ko"))], [])


class WhatWasFound(unittest.TestCase):
    """A rule that says something new says it in English only, and nobody would notice before a person meets it on a Korean screen."""
    LEVELS = {"low", "medium", "high", "critical"}
    GAP, SENTENCE = "\0", "runs data it decodes first"
    OF_AGENTS = {"mcp_server.py", "review.py"}  # these answer agents and models, in English
    # patterns, the evidence beside a finding, when something runs, a command to type, one half of a sentence, and what no name can make of an f-string
    NOT_SAID = re.compile(r"^(?:CVE-|https?:|pah )|\(\?|\\[bsw]|: (?:true|allServers|trust/autoApprove)$|^starting (?:it|Amp) in this folder$|is taken from$|: $|"
                          "files of the package differs|file of the package differ ")

    def says(self, node, names) -> list[str]:
        """What an expression can say, with GAP where a name is filled in."""
        if isinstance(node, ast.Constant):
            return [str(node.value)]
        if isinstance(node, ast.IfExp):
            return self.says(node.body, names) + self.says(node.orelse, names)
        if isinstance(node, ast.Name):
            return names.get(node.id, [self.GAP])
        if isinstance(node, ast.FormattedValue):
            return self.says(node.value, names)
        if isinstance(node, ast.JoinedStr):
            return self.joined([self.says(v, names) for v in node.values])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.joined([self.says(node.left, names), self.says(node.right, names)])
        return [self.GAP]

    @staticmethod
    def joined(parts) -> list[str]:
        out = [""]
        for some in parts:
            out = [a + b for a in out for b in some][:60]
        return out

    def found(self, tree) -> set[str]:
        """The sentences that stand beside a severity: in a call that reports a finding, or in what a check gives back."""
        out = set()
        inside = {id(n) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) for n in ast.walk(f)}
        for scope in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.Module))]:
            nodes = [n for n in ast.walk(scope) if isinstance(scope, ast.FunctionDef) or id(n) not in inside]
            names: dict[str, list[str]] = {}
            for n in nodes if isinstance(scope, ast.FunctionDef) else ():
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    names.setdefault(n.targets[0].id, []).extend(self.says(n.value, {}))
            names = {name: [x for x in dict.fromkeys(some) if x not in ("", "None", "False", "True", "0")][:12] or [self.GAP] for name, some in names.items()}
            for n in nodes:
                some = n.args if isinstance(n, ast.Call) else n.elts if isinstance(n, ast.Tuple) else ()
                if any(set(self.says(x, {})) & self.LEVELS or isinstance(x, ast.Name) and x.id in ("sev", "severity") for x in some):
                    out |= {said for x in some for said in self.says(x, names) if len(re.findall(r"[a-z]{2,}", said)) >= 2 and " " in said.strip() and not self.NOT_SAID.search(said)}
        return out

    def has_korean(self, said: str) -> bool:
        said = self.SENTENCE + said if said[:1] in " ,;" else said  # a note behind another sentence
        gaps = said.count(self.GAP)
        said = said.replace(self.GAP, "name", max(0, gaps - 4))
        for filled in itertools.product(("name", "", self.SENTENCE), repeat=min(gaps, 4)):
            text = said
            for x in filled:
                text = text.replace(self.GAP, x, 1)
            if HANGUL.search(lang.of_message(text, "ko")):
                return True
        return False

    def test_every_finding_is_told_in_korean(self):
        left, seen = [], 0
        for p in sorted((ROOT / "pah").rglob("*.py")):
            if p.name not in self.OF_AGENTS:
                some = self.found(ast.parse(p.read_text(encoding="utf-8")))
                seen += len(some)
                left += [(p.name, x.replace(self.GAP, "{}")) for x in sorted(some) if not self.has_korean(x)]
        self.assertEqual(left, [])
        self.assertGreater(seen, 700)

    def test_the_words_that_fill_a_gap_have_korean_too(self):
        """A phrase from a table in the code stands in the middle of a sentence: left in English it splits the Korean one."""
        from pah import cmdopts, effects, firstrun, flows, gate, nameflow, packages, pyflow, sidesteps
        from pah.surfaces import starters, taskfiles, workflows

        phrases = [x[-1] for x in (*effects._FINAL, *sidesteps._SOURCES, *sidesteps._CMDLETS, *cmdopts._HELPERS, *firstrun._FIRST.values(), *flows.ARGV_EXEC.values())]
        phrases += [*flows.INTERPRETERS.values(), *(x[0] for x in nameflow._PAGE), *pyflow._KEEPER, *gate.HOLDS.values(), *workflows.SEND_KIND.values()]
        # what something is that starts by itself, and when
        phrases += [y for x in (*packages.OTHER_BUILDS, *taskfiles._LAZY_LINES, *starters._KINDS) for y in x[1:3]]
        phrases = [x for x in dict.fromkeys(phrases) if " " in x]
        self.assertEqual([x for x in phrases if not HANGUL.search(lang.of_message(x, "ko") + lang.of_trigger(x, "ko"))], [])
        self.assertGreater(len(phrases), 130)


class Help(unittest.TestCase):
    def test_every_option_is_explained_in_korean(self):
        import argparse

        from pah import cli

        left, seen, todo = [], 0, [cli._parser()[0]]
        while todo:
            p = todo.pop()
            for text in (p.description, *(a.help for a in p._actions), *(c.help for a in p._actions for c in getattr(a, "_choices_actions", ()))):
                seen += bool(text)
                if text and text != argparse.SUPPRESS and not HANGUL.search(lang.of_message(text, "ko")):
                    left.append((p.prog, text))
            todo += [q for a in p._actions if isinstance(a, argparse._SubParsersAction) for q in a.choices.values()]
        self.assertEqual(left, [])
        self.assertGreater(seen, 150)


class Incidents(unittest.TestCase):
    def test_every_incident_is_told_in_korean_with_nothing_missing(self):
        for i in incidents.catalog():
            ko = incidents.in_words(i, "ko")
            for name in ("name", "summary"):
                self.assertTrue(HANGUL.search(getattr(ko, name)) or getattr(ko, name) == getattr(i, name), (i.id, name))
                self.assertEqual(lost(getattr(i, name), getattr(ko, name)), [], (i.id, name))
            for name in ("entry", "respond"):
                was, now = getattr(i, name), getattr(ko, name)
                self.assertEqual(len(was), len(now), (i.id, name))
                for a, b in zip(was, now, strict=True):
                    self.assertEqual(a.startswith("@"), b.startswith("@"), (i.id, a, b))
                    self.assertEqual(lost(a, b), [], (i.id, a, b))
            for a, b in zip(i.traces, ko.traces, strict=True):
                self.assertEqual((a.path, a.severity, a.match), (b.path, b.severity, b.match))
                self.assertTrue(HANGUL.search(b.what), (i.id, b.what))

    def test_shared_steps_are_written_out_in_both_languages(self):
        for i in incidents.catalog():
            en, ko = incidents.playbook(i), incidents.playbook(i, "ko")
            self.assertEqual(len(en), len(ko))
            for step in (*en, *ko):
                self.assertNotRegex(step, r"(?:^|\s)@[a-z]+(?:-[a-z]+)*$", i.id)
            for step in ko:
                self.assertRegex(step, HANGUL)

    def test_an_incident_is_found_by_a_korean_word(self):
        self.assertIn("stoatwaffle", [i.id for i in incidents.search("면접")])


class Sentences(unittest.TestCase):
    def test_names_and_paths_stay_as_they_are(self):
        said = lang.of_message("sends data out while installing or opening (to files.example.invalid)", "ko")
        self.assertRegex(said, HANGUL)
        self.assertIn("files.example.invalid", said)

    def test_a_sentence_nobody_translated_stays_whole(self):
        for text in ("registry = https://registry.example.invalid/", "a sentence that no rule of this program says", "", "{}", "{1}", "\\1", "을(를"):
            self.assertEqual(lang.of_message(text, "ko"), text)
        self.assertEqual(lang.of_message("anything", "en"), "anything")

    def test_a_name_cannot_fill_another_gap(self):
        """The names come from the checked files: braces and backslashes in them are letters."""
        for name in ("{1}", "{*}", "{1/}", "\\1", "\\g<0>", "을(를)"):
            said = lang.of_message(f"sends data out while installing or opening (to {name}.example)", "ko")
            self.assertRegex(said, HANGUL)
            self.assertIn(name.replace("을(를)", "을"), said)

    def test_a_sentence_in_a_gap_may_hold_the_sign_that_stands_behind_the_gap(self):
        inner = "fetches a Windows program that somebody left in a chat (Discord attachments)"
        said = lang.of_message(f"{inner} (setup.ps1, which this session wrote, does this)", "ko")
        self.assertTrue(said.startswith(lang.of_message(inner, "ko") + " ("), said)
        self.assertNotRegex(said, r"wrote|fetches")

    def test_of_two_ways_to_read_a_sentence_the_one_counts_that_knows_more_of_it(self):
        """"{} line {}: {*}" and "fetch {}" would make one sentence out of the halves of another."""
        said = lang.of_message("saves what “https://x.example/a.sh” sends and runs it in the same line (“sh a.sh”): fetch it first, so that it can be scanned before anything in it runs", "ko")
        self.assertEqual(said, "“https://x.example/a.sh”에서 받은 것을 같은 줄에서 바로 실행함 (“sh a.sh”): 실행하기 전에 검사할 수 있도록 먼저 받기만 하세요")
        self.assertEqual(lang.of_message("sends every environment variable to https://x.example/u, in ship() of b.py, in go() of a.py", "ko"),
                         "모든 환경 변수를 https://x.example/u로 보냄 (b.py의 ship() 안) (a.py의 go() 안)")

    def test_a_name_among_known_words_stays_as_it_is(self):
        self.assertEqual(lang.of_message("the service app can take over this computer (privileged, the Docker socket)", "ko"), "서비스 app이(가) 이 컴퓨터를 차지할 수 있음 (privileged, Docker 소켓)")
        said = "the service app can take over this computer (the Docker socket, something nobody has translated)"
        self.assertTrue(lang.of_message(said, "ko").endswith("(the Docker socket, something nobody has translated)"))

    def test_several_words_with_commas_are_looked_up_one_by_one(self):
        said = lang.of_message("sending data to x.example, reading credentials after WebFetch returned instructions aimed at the agent (22:59 gives the agent an order)", "ko")
        self.assertRegex(said, r"x\.example.*데이터 보내기, 자격 증명 읽기$")
        self.assertNotRegex(said, r"reading|sending|order")

    def test_a_record_that_was_cut_is_told_as_one(self):
        said = lang.of_message(f"sends data to x.example (unknown host) after this session read {session.LOST.partition('|')[2]}", "ko")
        self.assertRegex(said, r"^x\.example.*알 수 없는 호스트.*기록이 잘리거나 지워져서")

    def test_the_particles_in_the_tables_fit(self):
        nouns = {"효과", "경로", "통로", "게이트웨이", "사이", "차이", "누군가", "무언가", "불가", "증가", "모은", "이은"}  # these end in the letters of a particle
        wrong = []
        for name in ("ko.json", "incidents.ko.json"):
            for word, before, particle in re.findall(r"(([가-힣]+)(을|를|은|이|가|과|와|으로|로))(?![가-힣(])", (DATA / name).read_text(encoding="utf-8")):
                tail = (ord(before[-1]) - 0xAC00) % 28
                fits = {"을": tail, "은": tail, "이": tail, "과": tail, "를": not tail, "가": not tail, "와": not tail, "으로": tail not in (0, 8), "로": tail in (0, 8)}
                if not fits[particle] and word not in nouns:
                    wrong.append(word)
        self.assertEqual(wrong, [])

    def test_what_is_not_tried_could_not_have_fitted(self):
        """Only sentences are tried whose first and last letters are those of the text. The answer is the one that all of them together give."""
        for en in [*lang.table("ko")["messages"]][::7] + ["", " ", ",", "a", "a, b", "x: ", ": x", "sends {} to ", "\u00e9"]:
            text = en.replace("{*}", "reads the environment").replace("{}", "a.js")
            with mock.patch.object(lang, "_likely", side_effect=lambda name, _: lang._sentences(name)):
                want = lang.of_message(text, "ko")
            self.assertEqual(lang.of_message(text, "ko"), want, text)

    def test_a_long_name_does_not_take_long(self):
        """Every template is tried on what the checked files say. None of them may go back and forth in it."""
        import time

        began = time.perf_counter()
        for text in ("a: " * 4000, "(" * 9000, "installs " * 2000, "x" * 30000):
            lang.of_message(text, "ko")
        self.assertLess(time.perf_counter() - began, 5)

    def test_particles_follow_the_sound_before_them(self):
        for text, want in {"파일을(를) 읽음": "파일을 읽음", "스크립트을(를) 실행": "스크립트를 실행", "npm이(가)": "npm이", "curl이(가)": "curl이", "Kiro이(가)": "Kiro가",
                           "서버은(는)": "서버는", "`git`과(와)": "`git`과(와)", "서울(으)로": "서울로", "집(으)로": "집으로", "코드(으)로": "코드로", "'설정'을(를)": "'설정'을",
                           "3을(를)": "3을", "2을(를)": "2를", "괄호 (그대로)": "괄호 (그대로)",
                           "단계(지워졌음)을(를)": "단계(지워졌음)를", "(여러 조회)(으)로": "(여러 조회)로", "app.py(3번째 줄)이(가)": "app.py(3번째 줄)가"}.items():
            self.assertEqual(lang.particles(text), want)


class Hostile(unittest.TestCase):
    def test_a_name_full_of_sentences_is_not_looked_up_for_ever(self):
        """Whoever wrote the checked files chose the names in a finding. One that looked like many sentences at once took seconds."""
        holding = [(words, gaps) for words, gaps, *_ in lang._sentences("ko") if "{*}" in gaps]
        for start in range(0, len(holding), 7):
            text = "a: b (c)"
            for words, gaps in (holding * 2)[start:start + 9]:
                filled = iter([text if gap != "{}" else "n: n" for gap in gaps])
                text = "".join(w + next(filled, "") for w in words)
            with mock.patch.object(lang, "_likely", wraps=lang._likely) as asked:
                lang.of_message(text, "ko")
            self.assertLessEqual(asked.call_count, lang.MOST, text[:200])


class Chosen(unittest.TestCase):
    def test_the_language_of_the_system(self):
        names = ("PAH_LANG", "LC_ALL", "LC_MESSAGES", "LANG")
        clean = {k: v for k, v in os.environ.items() if k not in names}
        for said, want in (({"PAH_LANG": "ko"}, "ko"), ({"LANG": "ko_KR.UTF-8"}, "ko"), ({"LANG": "en_US.UTF-8"}, "en"), ({"PAH_LANG": "en", "LANG": "ko_KR.UTF-8"}, "en"),
                           ({"LC_ALL": "de_DE.UTF-8", "LANG": "ko_KR"}, "en")):
            with mock.patch.dict(os.environ, {**clean, **said}, clear=True):
                self.assertEqual(lang.system(), want, said)

    def test_a_mac_that_sets_no_variable(self):
        import plistlib

        clean = {k: v for k, v in os.environ.items() if k not in ("PAH_LANG", "LC_ALL", "LC_MESSAGES", "LANG")}
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {**clean, "HOME": home, "USERPROFILE": home}, clear=True), mock.patch.object(sys, "platform", "darwin"):
            self.assertEqual(lang.system(), "en")  # no such file
            kept = Path(home, "Library/Preferences/.GlobalPreferences.plist")
            kept.parent.mkdir(parents=True)
            for said, want in (({"AppleLanguages": ["ko-KR", "en-KR"]}, "ko"), ({"AppleLanguages": ["en-KR", "ko-KR"]}, "en"), ({"AppleLanguages": []}, "en"), ({}, "en")):
                kept.write_bytes(plistlib.dumps(said, fmt=plistlib.FMT_BINARY))
                self.assertEqual(lang.system(), want, said)
            kept.write_bytes(b"not a list")
            self.assertEqual(lang.system(), "en")

    def test_an_unknown_language_is_english(self):
        lang.speak("xx")
        self.assertEqual((lang.now(), lang.say("yes", "네")), ("en", "yes"))
        lang.speak("ko")
        self.assertEqual(lang.say("yes", "네"), "네")
        lang.speak("en")


if __name__ == "__main__":
    unittest.main()
