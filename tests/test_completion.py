"""The Tab key: what `pah completion` offers, and that each shell's few lines really get it from there."""
from __future__ import annotations

import argparse
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
os.environ["PAH_LANG"] = "en"
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pah import cli, completion, lang, session, shields  # noqa: E402


def after(*words: str) -> list[str]:
    return [word for word, _ in completion.candidates(list(words))[0]]


class WhatComesNext(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(lang, "_now", "en")
        patch.start()
        self.addCleanup(patch.stop)

    def test_every_command_and_every_option_is_offered(self):
        parser, known = cli._parser()
        self.assertEqual(sorted(after("")), sorted({*known, "help"} - {"hook", "mcp"}))

        def walk(p: argparse.ArgumentParser, path: list[str]):
            shown = {max(a.option_strings, key=len) for a in p._actions if a.option_strings and a.help != argparse.SUPPRESS}
            self.assertEqual(set(after(*path, "-")), shown, path)
            for a in p._actions:
                for name, below in a.choices.items() if isinstance(a, argparse._SubParsersAction) else ():
                    if path or name not in ("hook", "mcp"):
                        self.assertIn(name, after(*path, name[:-1]))
                        walk(below, [*path, name])
                if a.option_strings and a.choices:
                    self.assertEqual(after(*path, max(a.option_strings, key=len), ""), list(map(str, a.choices)))

        walk(parser, [])

    def test_a_word_is_explained_in_the_readers_language(self):
        self.assertEqual(dict(completion.candidates(["session", ""])[0])["show"], "one, step by step")
        self.assertEqual(dict(completion.candidates(["watch", ""])[0])["accept"], "the changes are yours")
        with mock.patch.object(lang, "_now", "ko"):
            for words in ([""], ["shield", ""], ["session", ""], ["scan", "--"], ["install", "--"]):
                for word, what in completion.candidates(words)[0]:
                    self.assertRegex(what or "가", "[가-힣]", (words, word))
                    self.assertLess(len(what), 101)

    def test_what_stands_there_already_decides(self):
        self.assertEqual(after("ses"), ["session"])
        self.assertEqual(after("SES"), ["session"])
        self.assertEqual(after("scan", ".", "--format", "j"), ["json"])
        self.assertEqual(after("scan", "--format=j"), ["--format=json"])
        self.assertNotIn("--online", after("scan", "--online", "--"))
        self.assertIn("--package", after("shield", "add", "--package", "npm:x@1", "--"))  # may be given more than once
        self.assertEqual(after("help", "inst"), ["install"])
        self.assertEqual(after("sweep", "--only", "downloads", "c"), ["code"])
        self.assertEqual(after("install", "codex", "c"), ["claude-code", "cursor", "copilot", "cline"])
        self.assertEqual(after("incident", "show", "glassw"), ["glassworm"])
        self.assertEqual(completion.candidates(["checkup", ""]), completion.candidates(["checkup", "-"]))  # nothing else fits: the options
        for words in (["nonsense-that-is-no-command", ""], ["gate", "run", "--", "np"], ["shield", "nonsense", "x"]):
            self.assertEqual(after(*words), [], words)

    def test_where_a_file_belongs_the_shell_is_asked_for_files(self):
        for words in (["sc"], ["scan", ""], ["scan", "--html", ""], ["diff", "a.zip", ""], ["trust", ""], ["./here", ""], ["shield", "import", ""], ["quarantine", "add", ""], ["check-command", "--cwd", ""]):
            self.assertTrue(completion.candidates(words)[1], words)
        for words in (["session", "show", ""], ["scan", "--fo"], ["shield", "add", "--path", ""], ["scan", "--max-seconds", ""], ["incident", ""]):
            self.assertFalse(completion.candidates(words)[1], words)

    def test_the_sessions_and_shields_of_this_computer(self):
        shield = {"id": "local-20261225-1a2b", "reason": "hijacked release"}
        row = {"id": "152e7c4d2eaf0011", "last": 0, "steps": 1, "cwd": "/x"}
        with mock.patch.object(session, "sessions", return_value=[row]), mock.patch.object(shields, "load", return_value=[shield]):
            self.assertEqual(after("session", "show", ""), ["latest", "152e7c4d2eaf"])
            self.assertEqual(after("session", "clear", "15"), ["152e7c4d2eaf"])
            self.assertEqual(completion.candidates(["shield", "enforce", ""])[0], [("local-20261225-1a2b", "hijacked release")])

    def test_a_name_that_a_shell_would_run_is_not_given_out(self):
        names = ["plain-1", "$(touch ran)", "`touch ran`", "a b", "x;touch ran", "-rf", "--yes", "\x1b[2J", "x\ny", "x" * 500, "이름"]
        with mock.patch.object(shields, "load", return_value=[{"id": n, "reason": f"$(touch ran)\n{n}"} for n in names]):
            self.assertEqual(after("shield", "enforce", ""), ["plain-1"])
            with mock.patch.dict(os.environ, {completion.WORDS: completion.BETWEEN.join(("shield", "enforce", ""))}):
                self.assertEqual(completion.answer(), "plain-1\t$(touch ran) plain-1\n")

    def test_damaged_files_leave_the_key_without_an_answer(self):
        with mock.patch.object(shields, "load", side_effect=ValueError("damaged")), mock.patch.object(session, "sessions", side_effect=OSError("gone")):
            self.assertEqual([w for w in after("shield", "enforce", "") + after("session", "show", "") if not w.startswith("--")], [])

    def test_how_to_set_it_up(self):
        for name, word in (("en", "Tab key"), ("ko", "Tab 키")):
            with mock.patch.object(lang, "system", return_value=name), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["completion"]), 0)
            self.assertIn(word, out.getvalue())
            for shell, command in completion.told():
                self.assertIn(command, out.getvalue(), shell)
        self.assertEqual({shell.lower() for shell, _ in completion.told()}, set(completion.SCRIPTS))
        for shell in completion.SCRIPTS:
            text = completion.script(shell)
            self.assertTrue(text.isascii() and text.endswith("\n") and "Tab completion for pah" in text, shell)  # Add-Content keeps the encoding of a profile only for these


class InAShell(unittest.TestCase):
    """The scripts themselves, wherever the shell is there."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(prefix="pah-completion-", ignore_cleanup_errors=True)
        cls.bin = Path(cls.dir.name) / "bin"
        cls.bin.mkdir()
        entry = ROOT / "pah" / "entry.py"
        (cls.bin / "pah").write_text(f"#!/bin/sh\nexec '{Path(sys.executable).as_posix()}' -I -S '{entry.as_posix()}' \"$@\"\n", encoding="utf-8", newline="\n")
        (cls.bin / "pah").chmod(0o755)
        (cls.bin / "pah.cmd").write_text(f'@"{sys.executable}" -I -S "{entry}" %*\r\n', encoding="utf-8")
        for shell in completion.SCRIPTS:
            (cls.bin / f"load.{shell}").write_text(completion.script(shell), encoding="ascii", newline="\n")
        cls.env = {**os.environ, "PATH": f"{cls.bin}{os.pathsep}{os.environ['PATH']}", "PAH_LANG": "ko", "PAH_HOME": str(Path(cls.dir.name) / "state")}

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def run_in(self, *command: str) -> str:
        done = subprocess.run(command, env=self.env, cwd=self.dir.name, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        self.assertEqual((done.returncode, done.stderr.strip()), (0, ""), done.stdout[-500:])
        return done.stdout

    def test_bash(self):
        bash = shutil.which("bash", path=self.env["PATH"])
        if not bash or "system32" in bash.lower() or "windowsapps" in bash.lower():  # there it is the start of WSL
            self.skipTest("no bash here")
        press = 'press() { COMP_WORDS=("$@"); COMP_CWORD=$(($# - 1)); _pah; echo "${COMPREPLY[*]-}"; }\n'  # the bash of macOS calls an empty list unbound
        said = self.run_in(bash, "--norc", "-c", f"set -u; . bin/load.bash\n{press}press pah sess; press pah session ''; press pah scan --format = j; press pah incident show glassw; press pah scan ./x; complete -p pah")
        self.assertEqual(said.splitlines(), ["session", "list show clear", "json", "glassworm", "", "complete -o default -F _pah pah"])

    def test_zsh(self):
        if not shutil.which("zsh"):
            self.skipTest("no zsh here")
        stubs = "compdef() { print -r -- compdef $* }; _describe() { print -rl -- ${(P)2} }; _files() { print files }\n"
        lines = (["sess"], ["session", ""], ["watch", ""], ["scan", "./x"])
        press = "; ".join("press pah " + " ".join(word or "''" for word in words) for words in lines)
        said = self.run_in("zsh", "-f", "-c", f"{stubs}. bin/load.zsh\npress() {{ words=(\"$@\"); CURRENT=$#; _pah }}\n{press}")
        self.assertEqual(said.splitlines(), ["compdef _pah pah", *(line.replace("\t", ":", 1) for words in lines for line in self.answered(words))])

    def test_fish(self):
        if not shutil.which("fish"):
            self.skipTest("no fish here")
        said = self.run_in("fish", "--no-config", "-c", "source bin/load.fish; complete -C 'pah sess'; complete -C 'pah watch '; complete -C 'pah scan bin/load.f'")
        self.assertEqual(said.splitlines(), [f"session\t{dict(self.korean(['']))['session']}", *(f"{w}\t{a}" for w, a in sorted(self.korean(["watch", ""]))), "bin/load.fish"])

    def test_powershell(self):
        shells = [s for s in ("powershell", "pwsh") if shutil.which(s)]
        if not shells:
            self.skipTest("no PowerShell here")
        lines = ["pah sess", "pah watch ", "pah scan --format ", "pah scan --format=j", "pah scan 'a b' --fo", "pah incident show glassw"]
        ask = "; ".join(f"$l = '{line.replace(chr(39), chr(39) * 2)}'; ((TabExpansion2 $l $l.Length).CompletionMatches | % {{ $_.CompletionText + '=' + $_.ToolTip }}) -join '|'" for line in lines)
        for shell in shells:
            said = self.run_in(shell, "-NoProfile", "-NonInteractive", "-Command",
                               f"[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; Get-Content bin/load.powershell -Raw | Invoke-Expression; {ask}; \"left: [$env:PAH_WORDS]\"")
            session_, watch = dict(self.korean([""]))["session"], "|".join(f"{w}={a}" for w, a in self.korean(["watch", ""]))
            self.assertEqual(said.splitlines(), [f"session={session_}", watch, "text=text|json=json|sarif=sarif", "--format=json=--format=json", "--format=--format", "glassworm=GlassWorm", "left: []"], shell)

    @staticmethod
    def answered(words: list[str]) -> list[str]:
        with mock.patch.dict(os.environ, {completion.WORDS: completion.BETWEEN.join(words)}), mock.patch.object(lang, "_now", "ko"):
            return completion.answer().splitlines()

    @staticmethod
    def korean(words: list[str]) -> list[tuple[str, str]]:
        with mock.patch.object(lang, "_now", "ko"):
            return completion.candidates(words)[0]


if __name__ == "__main__":
    unittest.main()
