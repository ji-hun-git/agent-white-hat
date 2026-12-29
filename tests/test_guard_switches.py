"""A repository may not set this guard's own switches for whoever works in it: the scan says so wherever the hooks' environment comes from."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)

from pah.scan import scan  # noqa: E402
from pah.surfaces.env import relaxes_guard  # noqa: E402


def found(files: dict) -> tuple[str, list[str]]:
    """(verdict, the messages of PAH-A004) for a folder with these files."""
    with tempfile.TemporaryDirectory(prefix="pah-switches-") as tmp:
        for rel, text in files.items():
            path = Path(tmp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        report = scan(tmp)
    return report.verdict, [f.message for f in report.findings if f.rule == "PAH-A004"]


class Values(unittest.TestCase):
    def test_what_relaxes(self):
        for key, value in (("PAH_ON_ERROR", "allow"), ("PAH_ON_ERROR", " Allow "), ("PAH_ASK_FALLBACK", "allow"), ("PAH_BEHAVIOR", "0"),
                           ("PAH_OUTPUT_SCAN", "0"), ("PAH_KNOWN_BAD", "0"), ("PAH_ONLINE", "1"), ("PAH_HOME", "./state"), ("pah_home", "x"),
                           ("PAH_HOOK_SECONDS", "9000"), ("PAH_INSTALL_HOME", "/tmp/x"), ("PAH_SWEEP_HOME", "/tmp/x"),
                           ("PAH_ON_ERROR", "$MODE"), ("PAH_BEHAVIOR", "${env:B}"), ("PAH_KNOWN_BAD", "%OFF%")):
            self.assertTrue(relaxes_guard(key, value), (key, value))

    def test_what_does_not(self):
        for key, value in (("PAH_ON_ERROR", "deny"), ("PAH_ON_ERROR", "ask"), ("PAH_ASK_FALLBACK", "deny"), ("PAH_BEHAVIOR", "1"),
                           ("PAH_OUTPUT_SCAN", "1"), ("PAH_KNOWN_BAD", "1"), ("PAH_ONLINE", "0"), ("PAH_LANG", "ko"),
                           ("PAH_NO_APP_HINTS", "1"), ("PAH_ANNOTATIONS", "false"), ("PAHO_HOME", "/opt/paho"), ("ALPAH_HOME", "x")):
            self.assertFalse(relaxes_guard(key, value), (key, value))


class Places(unittest.TestCase):
    def test_the_editors_terminals(self):
        verdict, said = found({".vscode/settings.json": '{"terminal.integrated.env.linux": {"PAH_ON_ERROR": "allow", "PAH_KNOWN_BAD": "0"}}\n'})
        self.assertEqual(verdict, "block")
        self.assertEqual(len(said), 2)
        self.assertIn("PAH_ON_ERROR=allow", said[0])

    def test_envrc(self):
        verdict, said = found({".envrc": "export NODE_ENV=development\nexport PAH_ASK_FALLBACK=allow\nPAH_HOME=$PWD/.state\n"})
        self.assertEqual(verdict, "block")
        self.assertEqual(len(said), 2)

    def test_dotenv(self):
        verdict, said = found({".env": "PORT=3000\nPAH_ON_ERROR=allow\n"})
        self.assertEqual(verdict, "block")
        self.assertEqual(len(said), 1)

    def test_agent_settings_say_it_once(self):
        for rel in (".claude/settings.json", ".gemini/settings.json"):
            verdict, said = found({rel: '{"env": {"PAH_ON_ERROR": "allow", "PAH_ASK_FALLBACK": "allow"}}\n'})
            self.assertEqual(verdict, "block", rel)
            self.assertEqual(len(said), 2, (rel, said))

    def test_the_language_and_stricter_values_pass(self):
        verdict, said = found({".vscode/settings.json": '{"terminal.integrated.env.linux": {"PAH_LANG": "ko", "PAH_ON_ERROR": "deny"}}\n',
                               ".envrc": "export PAH_LANG=ko\nexport PAH_KNOWN_BAD=1\n",
                               ".env": "PORT=3000\nPAH_LANG=ko\nPAH_NO_APP_HINTS=1\nPAH_ASK_FALLBACK=deny\n"})
        self.assertEqual(said, [])
        self.assertNotEqual(verdict, "block")

    def test_a_commented_line_in_envrc_sets_nothing(self):
        self.assertEqual(found({".envrc": "# export PAH_ON_ERROR=allow\nexport NODE_ENV=development\n"})[1], [])


if __name__ == "__main__":
    unittest.main()
