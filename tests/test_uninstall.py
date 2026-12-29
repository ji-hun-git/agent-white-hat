"""What `pah install`, `pah gate install` and `pah install --mcp --skills` put into the settings, `pah uninstall` takes out again: every file is as it was."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", tempfile.mkdtemp())
os.environ["PAH_LANG"] = "en"
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pah import cli, gatesetup, guard, install, prepared, protect, uninstall  # noqa: E402


def js(data) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


BEFORE = {
    ".claude/settings.json": js({"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-own-check"}]}]}}),
    ".claude.json": js({"mcpServers": {"notes": {"command": "npx", "args": ["-y", "notes-server"]}}, "projects": {"/work": {"mcpServers": {"files": {"command": "files-server", "args": []}}}}}),
    ".cursor/mcp.json": js({"mcpServers": {"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}}}),
    ".gemini/settings.json": js({"theme": "한글", "hooks": {"BeforeTool": [{"matcher": ".*", "hooks": [{"type": "command", "command": "pahtest hook pre"}]}]}}).replace("\n", "\r\n"),
    ".codex/config.toml": 'model = "gpt"\n\n[mcp_servers.other]\ncommand = "x"\n\n# what I tried last week\n[profiles.fast]\nmodel = "small"\n',
}


class Uninstall(unittest.TestCase):
    maxDiff = 6000

    def setUp(self):
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        gone = {k: "" for k in ("CODEX_HOME", "COPILOT_HOME")}
        for patch in (mock.patch.dict(os.environ, {"PAH_INSTALL_HOME": str(self.home), **gone}), mock.patch.object(cli, "_log")):
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, files: dict) -> None:
        for name, text in files.items():
            (self.home / name).parent.mkdir(parents=True, exist_ok=True)
            (self.home / name).write_bytes(text.encode())

    def files(self) -> dict:
        return {p.relative_to(self.home).as_posix(): p.read_bytes().decode() for p in self.home.rglob("*") if p.is_file() and ".pah-backup-" not in p.name}

    def said(self, *argv: str) -> str:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["uninstall", *argv]), 0)
        return " ".join(out.getvalue().split())

    def put_in(self, agents=install.AGENT_NAMES) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            install.apply(install.build(list(agents), skills=True, mcp=True), True)
            install.apply(gatesetup.plan(), True)

    def test_everything_put_in_comes_out_and_nothing_else(self):
        self.write(BEFORE)
        folders = {p for p in self.home.rglob("*") if p.is_dir()}
        self.put_in()
        server = {"command": "pah", "args": ["mcp"]}  # what `claude mcp add` writes when the person runs it
        data = json.loads((self.home / ".claude.json").read_text(encoding="utf-8"))
        data["mcpServers"][install.MARK] = server
        self.write({".claude.json": js(data)})
        there = self.files()
        self.assertGreater(len(there), 20)
        self.assertTrue(all(there[name] != text for name, text in BEFORE.items()))

        shown = self.said()
        self.assertEqual(self.files(), there)  # shown, not done
        self.assertIn("Nothing is changed yet. To do it (a copy of each changed file is kept): pah uninstall --yes", shown)
        self.assertIn("without the gate again: notes, files", shown)
        self.assertIn("Close Claude Code first", shown)

        self.assertIn("Done. Restart the agents that are running.", self.said("--yes"))
        self.assertEqual(self.files(), BEFORE)
        self.assertEqual({p for p in self.home.rglob("*") if p.is_dir()}, folders)
        self.assertIn("Nothing to change.", self.said("--yes"))

    def test_agents_that_had_no_settings_have_none_again(self):
        self.put_in()
        self.assertIn(".kiro/hooks/personal-anti-hack.json", self.files())
        self.said("--yes")
        self.assertEqual([p.as_posix() for p in self.home.rglob("*")], [])

    def test_a_link_to_the_settings_stays(self):
        """Settings that somebody keeps in a folder of their own, with a link to them where the agent looks."""
        kept = self.home / "dotfiles" / "gemini.json"
        kept.parent.mkdir()
        kept.write_text("{}\n", encoding="utf-8")
        (self.home / ".gemini").mkdir()
        try:
            (self.home / ".gemini" / "settings.json").symlink_to(kept)
        except OSError:
            self.skipTest("this account may not make links")
        self.put_in(("gemini",))
        self.assertIn("hook pre", kept.read_text(encoding="utf-8"))
        self.said("--yes")
        self.assertTrue((self.home / ".gemini" / "settings.json").is_symlink())
        self.assertEqual(kept.read_text(encoding="utf-8"), "{}\n")

    def test_one_agent_alone(self):
        self.put_in(("cursor", "gemini"))
        there = self.files()
        said = self.said("cursor", "--yes")
        self.assertNotIn("remove the program", said)
        self.assertEqual(set(there) - set(self.files()), {".cursor/hooks.json"})
        self.assertEqual({k: v for k, v in there.items() if k != ".cursor/hooks.json"}, self.files())
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["uninstall", "nobody"]), 64)
        self.assertIn("no such agent: nobody", err.getvalue())

    def test_hooks_that_piled_up_become_one_and_then_none(self):
        """0.8.0 on Windows wrote `…/pah.EXE hook pre` and did not know it again: one more of each hook every time."""
        mine = {"matcher": "Bash", "hooks": [{"type": "command", "command": "my-own-check"}]}
        old = {"matcher": "Bash", "hooks": [{"type": "command", "command": '"C:/Users/x y/Scripts/pah.EXE" hook pre', "timeout": 60}]}
        both = {"matcher": "Bash", "hooks": [old["hooks"][0], mine["hooks"][0]]}  # somebody put both into one entry
        self.write({".claude/settings.json": js({"hooks": {"PreToolUse": [old, mine, old, both, old]}})})
        with contextlib.redirect_stdout(io.StringIO()):
            install.apply(install.build(["claude-code"], skills=False, mcp=False), True)
        now = json.loads(self.files()[".claude/settings.json"])["hooks"]
        self.assertEqual([install._is_ours(e) for e in now["PreToolUse"]], [True, False, False])
        self.assertEqual(now["PreToolUse"][1:], [mine, mine])
        self.assertEqual([len(now[e]) for e in ("PostToolUse", "SessionStart")], [1, 1])
        self.said("--yes")
        self.assertEqual(json.loads(self.files()[".claude/settings.json"]), {"hooks": {"PreToolUse": [mine, mine]}})

    def test_what_the_person_made_stays_and_is_named(self):
        self.put_in(("claude-code",))
        own = {".claude/skills/malware-audit/my-notes.md": "mine\n", ".cline/hooks/PreToolUse.py": "print('my own hook')\n",
               ".claude/skills/other/SKILL.md": "---\nname: other\n---\n", ".bashrc": "alias ll='ls -l'\n_pah() { pah completion --words; }\n",
               "Documents/Cline/Hooks/PreToolUse.py": f"# {install.MARK}: copied\n"}
        self.write(own | {".claude/settings.json": js({**json.loads(self.files()[".claude/settings.json"]), "enabledPlugins": {"personal-anti-hack@personal-anti-hack": True}})})
        said = self.said("--yes")
        self.assertEqual(self.files(), own | {".claude/settings.json": js({"enabledPlugins": {"personal-anti-hack@personal-anti-hack": True}})})
        for words in ("malware-audit holds files this version did not put there", "/plugin uninstall personal-anti-hack@personal-anti-hack", "The lines for the Tab key that you added yourself are left",
                      "A copy of the guard's hook for the VS Code extension is left"):
            self.assertIn(words, said)

    def test_a_file_that_cannot_be_read_is_named_and_left(self):
        self.write({".cursor/hooks.json": '{ "hooks": '})
        self.assertIn("hooks.json is not valid JSON; fix it, then run this again", self.said("--yes"))
        self.assertEqual(self.files(), {".cursor/hooks.json": '{ "hooks": '})

    def test_the_server_in_codex_settings_whatever_was_written_around_it(self):
        mine = '# mine\n[mcp_servers.other]\ncommand = "x"\n'
        ours = f"[mcp_servers.{install.MARK}]\ncommand = 'pah'\nargs = [\n    'mcp',\n]\nstartup_timeout_sec = 20\n"
        for before, after in ((mine + "\n" + ours, mine), (ours + "\n" + mine, "\n" + mine), (mine + "\n" + ours + "# about the next one\n[a]\nb = 1\n", mine + "# about the next one\n[a]\nb = 1\n"),
                              (ours + f'\n[mcp_servers.{install.MARK}.env]\nX = "1"\n\n' + mine, "\n" + mine), (ours.replace(install.MARK, f'"{install.MARK}"'), None),
                              (f'[mcp_servers.{install.MARK}-two]\ncommand = "y"\n', f'[mcp_servers.{install.MARK}-two]\ncommand = "y"\n')):
            self.write({".codex/config.toml": before})
            self.said("--yes")
            self.assertEqual(self.files().get(".codex/config.toml"), after, before)

    def test_the_start_at_login_ends_with_a_yes_only(self):
        self.assertFalse(protect.starts_at_login())  # a home that is not this computer's
        with mock.patch.object(protect, "starts_at_login", return_value=True), mock.patch.object(protect, "apply_plan", return_value=[]) as done:
            self.assertIn("Real-time protection will stop starting at login.", self.said())
            done.assert_not_called()
            self.said("--yes")
        done.assert_called_once_with(protect.login_plan([""], remove=True))

    def test_the_log_says_it_in_words(self):
        files = [f"/home/a/.claude/skills/{name}" for name in ("malware-audit/SKILL.md", "malware-audit/.personal-anti-hack", "app-security/SKILL.md")]
        self.assertEqual(cli._log_details({"agents": ["cursor"], "files": ["/home/a/.cursor/hooks.json", *files], "login": True}), "cursor, /home/a/.cursor/hooks.json, /home/a/.claude/skills, no start at login")
        self.assertEqual(cli._log_details({"agents": [], "files": files, "login": False}), "/home/a/.claude/skills")

    def test_the_last_step_fits_how_it_was_installed(self):
        for here, command in (("/home/a/.local/share/pipx/venvs/agent-white-hat/lib/python3.12/site-packages/pah/uninstall.py", "pipx uninstall agent-white-hat"),
                              ("/home/a/.local/share/uv/tools/agent-white-hat/lib/python3.12/site-packages/pah/uninstall.py", "uv tool uninstall agent-white-hat"),
                              ("/srv/venv/lib/python3.12/site-packages/pah/uninstall.py", "pip uninstall agent-white-hat"),
                              ("/home/a/.claude/plugins/cache/personal-anti-hack/pah/uninstall.py", "/plugin uninstall personal-anti-hack")):
            with mock.patch.object(uninstall, "__file__", here), mock.patch.object(uninstall, "ENTRY", self.home / "none"):
                self.assertEqual(uninstall.last_steps()[0][1], command)
        self.assertIn("this folder", uninstall.last_steps()[0][0])

    def test_nothing_is_left_for_pip_to_trip_over(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(prepared, "_file", return_value=os.path.join(d, "patterns.cpython-312-1.kept")), \
                mock.patch.object(sys, "dont_write_bytecode", False):
            for name in ("patterns.cpython-312-1.kept", "patterns.cpython-313-2.kept.77", "cli.cpython-312.pyc"):
                (Path(d) / name).write_bytes(b"x")
            prepared.forget()
            self.assertEqual(os.listdir(d), ["cli.cpython-312.pyc"])
            with mock.patch.dict(prepared._new, {b"x" * 16: b"y"}, clear=True):
                prepared.keep()
            self.assertEqual(os.listdir(d), ["cli.cpython-312.pyc"])


class NotByAnAgent(unittest.TestCase):
    """An agent that somebody else steers would begin with this."""

    def test_taking_the_guard_out_is_asked_about(self):
        elsewhere = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, elsewhere, True)
        for command in ("pah uninstall --yes", "pah uninstall cursor --yes", "pah.EXE uninstall --yes", "python -I pah_entry.py uninstall --yes", "echo y | pip uninstall agent-white-hat",
                        "pip uninstall -y agent_white_hat", "python3 -m pip uninstall -y personal-anti-hack", "pipx uninstall agent-white-hat", "uv tool uninstall agent-white-hat",
                        "uv pip uninstall requests agent-white-hat", "pip un'install' -y agent-white-hat"):
            self.assertEqual(guard.check_command(command, elsewhere).action, "ask", command)
        for command in ("pah uninstall", "pah uninstall --help", "pip uninstall -y requests", "pip show agent-white-hat", "pip install agent-white-hat", "uv remove white-hat"):
            self.assertEqual(guard.check_command(command, elsewhere).action, "defer", command)

    def test_the_guards_functions_called_from_a_program(self):
        elsewhere = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, elsewhere, True)
        for expected, codes in (("ask", ("from pah.guard import set_trust; set_trust('x')", "from pah import guard; guard.set_trust('/x')", "from pah.session import clear; clear()",
                                         "from pah import uninstall, install; install.carry_out(uninstall.plans())", "import pah.protect as p; p.apply_plan([])", "from pah import shields; shields.untrust_key('x')")),
                                ("defer", ("from pah import guard; print(guard.check_command('ls'))", "from pah import session; s = set(); s.add(1); print(session.SESSIONS)", "import pah; print(pah.__version__)",
                                           "from pah.install import build; print(build(['codex'], False, False))"))):
            for code in codes:
                self.assertEqual(guard.check_command(f'python -c "{code}"', str(elsewhere)).action, expected, code)
                (elsewhere / "x.py").write_text("import os\n" + code.replace("; ", "\n") + "\n", encoding="utf-8")  # and over several lines of a file
                self.assertEqual(guard.check_command("python x.py", str(elsewhere)).action, expected, code)


if __name__ == "__main__":
    unittest.main()
