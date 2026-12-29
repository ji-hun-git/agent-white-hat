"""The pages a visitor reads: every link leads somewhere, and one version number is written everywhere."""
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the state of the person running the tests

from pah import __version__  # noqa: E402
from pah.scan import scan  # noqa: E402

PAGES = [ROOT / n for n in ("README.md", "README.ko.md", "AGENTS.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md")]
PAGES += sorted((ROOT / "docs").glob("*.md")) + sorted((ROOT / "docs" / "releases").glob("*.md"))
OWN = re.compile(r"https://(?:raw\.githubusercontent\.com/ji-hun-git/agent-white-hat|github\.com/ji-hun-git/agent-white-hat/blob)/v[\d.]+/([^)\s\"]+)")


def text_of(page: Path) -> str:
    """The page without its code blocks and inline code."""
    text = re.sub(r"^```.*?^```", "", page.read_text(encoding="utf-8"), flags=re.M | re.S)
    return re.sub(r"`[^`\n]*`", "", text)


def anchors(page: Path) -> set[str]:
    """The anchors GitHub gives the headings of a page."""
    found: dict[str, int] = {}
    out = set()
    body = re.sub(r"^```.*?^```", "", page.read_text(encoding="utf-8"), flags=re.M | re.S)
    for title in re.findall(r"^#{1,6} +(.+?) *$", body, flags=re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n = found.get(slug, 0)
        out.add(f"{slug}-{n}" if n else slug)
        found[slug] = n + 1
    return out | set(re.findall(r"<a (?:id|name)=\"([^\"]+)\"", body))


class LinkTest(unittest.TestCase):
    def test_links_between_pages_lead_somewhere(self):
        self.maxDiff = None
        broken = []
        for page in PAGES:
            text = text_of(page)
            links = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r"(?:src|srcset|href)=\"([^\"]+)\"", text)
            for link in links:
                own = OWN.fullmatch(link)
                if own:  # a release's notes name this repository's files by their full address
                    base, link = ROOT, own.group(1)
                elif re.match(r"[a-z]+:", link):
                    continue
                else:
                    base = page.parent
                path, _, anchor = link.partition("#")
                target = (base / path).resolve() if path else page
                if not target.exists():
                    broken.append(f"{page.name}: {link}")
                elif anchor and target.suffix == ".md" and anchor not in anchors(target):
                    broken.append(f"{page.name}: {link} (no such heading)")
        self.assertEqual(broken, [])


class OwnScanTest(unittest.TestCase):
    def test_the_guard_does_not_take_its_own_words_for_an_attack(self):
        """The pages show what it reports, the demonstration holds an attack, and the table of Korean texts says what attackers say. CI scans all of the repository."""
        for name in ("docs", "pah/data", "pah/demo.py", "README.md", "README.ko.md", "CHANGELOG.md"):
            report = scan(ROOT / name)
            self.assertEqual([(f.rule, f.path, f.line, f.message[:120]) for f in report.findings if f.severity not in ("low", "info")], [], name)


class VersionTest(unittest.TestCase):
    def read(self, name: str) -> str:
        return (ROOT / name).read_text(encoding="utf-8")

    def test_every_file_names_the_same_version(self):
        self.assertIn(f'\nversion = "{__version__}"\n', self.read("pyproject.toml"))
        self.assertIn(f'\nversion: "{__version__}"\n', self.read("CITATION.cff"))
        self.assertEqual(json.loads(self.read("web/package.json"))["version"], __version__)
        self.assertEqual(json.loads(self.read(".claude-plugin/plugin.json"))["version"], __version__)
        self.assertEqual(json.loads(self.read(".claude-plugin/marketplace.json"))["plugins"][0]["version"], __version__)

    def test_examples_use_the_current_release(self):
        pin = re.compile(r"agent-white-hat(?:@v|/archive/refs/tags/v)(\d+\.\d+\.\d+)|^ +rev: v(\d+\.\d+\.\d+)", re.M)
        for page in PAGES:
            if page.parent.name == "releases" or page.name == "CHANGELOG.md":
                continue
            for m in pin.finditer(page.read_text(encoding="utf-8")):
                self.assertEqual(m.group(1) or m.group(2), __version__, page.name)

    def test_the_release_has_notes(self):
        self.assertTrue(self.read(f"docs/releases/v{__version__}.md").startswith(f"# agent-white-hat {__version__}"))
        self.assertIn(f"\n## {__version__} (", self.read("CHANGELOG.md"))


if __name__ == "__main__":
    unittest.main()
