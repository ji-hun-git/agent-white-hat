"""Known malicious releases (0.6): the bundled list, how versions are matched, and where the scan and the guard use
it. Also the lockfile patterns it relies on, which must stay linear on hostile input."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", tempfile.mkdtemp(prefix="pah-test-home-"))

from pah import compromised, guard, incidents  # noqa: E402
from pah.lockfiles import pins_in  # noqa: E402
from pah.scan import scan  # noqa: E402

DATA = json.loads(compromised.DATA.read_text(encoding="utf-8"))


def listed(names: str) -> set[str]:
    return {line.strip().lower() for line in (ROOT / "pah" / "data" / names).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")}


class Folder:
    def __init__(self, files: dict):
        self.root = Path(tempfile.mkdtemp(prefix="pah-test-repo-"))
        for rel, text in files.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")

    def __enter__(self) -> Path:
        return self.root

    def __exit__(self, *exc) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


class TheList(unittest.TestCase):
    def test_every_entry_can_be_read(self):
        catalog = {i.id for i in incidents.catalog()}
        for eco, packages in DATA["packages"].items():
            self.assertIn(eco, set(compromised.ECOSYSTEMS.values()))
            for name, rows in packages.items():
                for versions, ref, _published, _summary, incident in rows:
                    with self.subTest(eco=eco, name=name, versions=versions):
                        self.assertTrue(name and len(name) < 215)
                        if versions != "*":
                            for alternative in versions.split("||"):
                                self.assertIsNotNone(compromised._bounds(alternative), alternative)
                        self.assertTrue(re.fullmatch(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", ref)
                                        or ref.startswith("https://") or ref in DATA["sources"], ref)
                        self.assertTrue(not incident or incident in catalog, incident)
        for source in DATA["sources"].values():
            self.assertTrue(source["name"] and source["url"] and source["license"])

    def test_no_popular_package_is_condemned_whole(self):
        # A source that listed every version of a top-5,000 package would stop everyone's installs: never take that
        # on trust. Takeovers name the versions the attacker published.
        for eco, names in (("npm", listed("popular-npm.txt")), ("pypi", listed("popular-pypi.txt"))):
            for name, rows in DATA["packages"].get(eco, {}).items():
                for versions, *_ in rows:
                    with self.subTest(eco=eco, name=name):
                        self.assertFalse(name.lower() in names and (versions == "*" or not re.match(r"[=>]", versions)),
                                         f"{name}: {versions}")

    def test_the_takeovers_everyone_knows_are_in_it(self):
        for eco, name, version in (("npm", "debug", "4.4.2"), ("npm", "chalk", "5.6.1"), ("npm", "nx", "21.5.0"),
                                   ("npm", "@ctrl/tinycolor", "4.1.1"), ("npm", "event-stream", "3.3.6"),
                                   ("npm", "ua-parser-js", "0.7.29"), ("npm", "@solana/web3.js", "1.95.6"),
                                   ("npm", "keyv", "6.0.0"), ("pypi", "litellm", "1.82.7"),
                                   ("pypi", "ultralytics", "8.3.41"), ("crates.io", "proc-macro1", "1.0.107")):
            with self.subTest(name=name):
                self.assertIsNotNone(compromised.lookup(eco, name, version))


class Matching(unittest.TestCase):
    def test_exact_versions_and_ranges(self):
        hit = compromised.lookup
        self.assertIsNotNone(hit("npm", "chalk", "5.6.1"))
        self.assertIsNotNone(hit("npm", "chalk", "=5.6.1"))
        self.assertIsNotNone(hit("npm", "chalk", "v5.6.1"))
        self.assertIsNone(hit("npm", "chalk", "5.6.2"))
        self.assertIsNone(hit("npm", "chalk", "^5.6.1"))  # a range is not a version: it resolves elsewhere today
        self.assertIsNone(hit("npm", "chalk", "5.x"))
        self.assertIsNone(hit("npm", "chalk", None))
        self.assertIsNotNone(hit("npm", "@ctrl/tinycolor", "4.1.2"))
        self.assertIsNone(hit("npm", "@ctrl/tinycolor", "4.1.3"))
        self.assertIsNone(hit("npm", "@ctrl/tinycolor", "4.1.0"))
        self.assertIsNotNone(hit("npm", "fsevents", "1.2.9"))
        self.assertIsNone(hit("npm", "fsevents", "1.2.11"))
        self.assertIsNone(hit("npm", "fsevents", "2.3.3"))

    def test_names_as_each_ecosystem_spells_them(self):
        self.assertIsNotNone(compromised.lookup("PyPI", "LiteLLM", "1.82.7"))
        self.assertIsNotNone(compromised.lookup("pypi", "pytorch_lightning", "2.6.2"))
        self.assertIsNotNone(compromised.lookup("crates.io", "proc_macro1", "1.0.107"))
        self.assertIsNotNone(compromised.lookup("RubyGems", "strutil-core", "1.0.1"))
        self.assertIsNone(compromised.lookup("Go", "chalk", "5.6.1"))

    def test_release_numbers_compare_as_numbers(self):
        key = compromised._key
        self.assertEqual(key("1.107"), key("1.107.0"))
        self.assertLess(key("1.9.0"), key("1.10.0"))
        self.assertLess(key("1.2.3-beta.1"), key("1.2.3"))
        self.assertLess(key("1.2.3"), key("1.2.3.post1"))
        self.assertTrue(compromised._within(key("1.95.7"), ">= 1.95.6, < 1.95.8"))
        self.assertFalse(compromised._within(key("1.95.8"), ">= 1.95.6, < 1.95.8"))
        self.assertTrue(compromised._within(key("0.2.2"), "= 0.2.3 || = 0.2.2"))
        self.assertFalse(compromised._within(key("1.0.0"), "~> 1.0"))  # never guess at a range it cannot read

    def test_an_unversioned_install_matches_only_what_it_must_resolve_to(self):
        self.assertIsNotNone(compromised.lookup("npm", "postmark-mcp", None))  # every release from 1.0.16 on
        self.assertIsNone(compromised.lookup("npm", "postmark-mcp", "1.0.15"))
        self.assertIsNotNone(compromised.lookup("npm", "flatmap-stream", None))  # every version

    def test_the_switch(self):
        with mock.patch.dict(os.environ, {"PAH_KNOWN_BAD": "0"}):
            self.assertIsNone(compromised.lookup("npm", "chalk", "5.6.1"))

    def test_the_held_out_evaluation_runs_without_it(self):
        # bench/independent.py draws its samples from a dataset the list is partly built from
        sys.path.insert(0, str(ROOT / "bench"))
        import independent

        with mock.patch.dict(os.environ):
            independent._start_worker(None)
            self.assertFalse(compromised.enabled())
        self.assertTrue(compromised.enabled())

    def test_hostile_versions_are_cheap(self):
        started = time.monotonic()
        for text in ("1" * 100_000, "1." * 50_000, "1.2.3" + "-a" * 50_000, ">= " + "9" * 5_000):
            compromised.exact(text)
            compromised._key(text)
            compromised._bounds(text)
        compromised.manifest_pins("package.json", ('"' + "a" * 5000 + '": "' + "1" * 59) * 200)
        self.assertLess(time.monotonic() - started, 2)


class Lockfiles(unittest.TestCase):
    def test_hostile_lockfiles_are_linear(self):
        cases = [("yarn.lock", "a@1:\n" + "  x\n" * 60 + "b\n"),  # exponential before 0.6
                 ("yarn.lock", ("a@1:\n" + "    x:y\n" * 20) * 5_000),
                 ("requirements.txt", "\n" * 300_000),  # quadratic before 0.6
                 ("requirements.txt", ("a" * 5_000 + "\n") * 200),
                 ("pnpm-lock.yaml", ("  @" + "a" * 5_000 + "\n") * 200),
                 ("poetry.lock", ("[[package]]\n" + " " * 5_000 + "\n") * 200),
                 ("Gemfile.lock", ("    " + "a" * 5_000 + " (1\n") * 200),
                 ("go.sum", (" v" * 2_500 + "\n") * 200)]
        for name, text in cases:
            started = time.monotonic()
            pins_in(name, text)
            with self.subTest(name=name, size=len(text)):
                self.assertLess(time.monotonic() - started, 2)

    def test_ordinary_lockfiles_read_as_before(self):
        yarn = ('# yarn lockfile v1\n\n"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":\n  version "7.12.13"\n'
                '  resolved "https://registry.yarnpkg.com/x"\n\nlodash@^4.17.21:\n  version "4.17.21"\n')
        expected = [("npm", "@babel/code-frame", "7.12.13"), ("npm", "lodash", "4.17.21")]
        self.assertEqual([p[:3] for p in pins_in("yarn.lock", yarn)], expected)
        self.assertEqual([p[:3] for p in pins_in("yarn.lock", yarn.replace("\n", "\r\n"))], expected)
        berry = '__metadata:\n  version: 6\n\n"lodash@npm:^4.17.21":\n  version: 4.17.21\n  resolution: "x"\n'
        self.assertEqual([p[:3] for p in pins_in("yarn.lock", berry)], [("npm", "lodash", "4.17.21")])
        reqs = "django==2.2.0\n  flask[async] == 2.0.1 ; python_version>'3'\nflask>=2\n\n\nrequests==2.31.0\r\n"
        self.assertEqual([p[2:] for p in pins_in("requirements.txt", reqs)],
                         [("2.2.0", 1), ("2.0.1", 2), ("2.31.0", 6)])


class Scan(unittest.TestCase):
    def test_what_a_project_would_install(self):
        files = {
            "package.json": {"name": "app", "dependencies": {"chalk": "^5.6.0", "nx": "21.5.0", "left-pad": "1.3.0"}},
            "package-lock.json": {"lockfileVersion": 3, "packages": {"": {"name": "app"},
                                                                     "node_modules/debug": {"version": "4.4.2"}}},
            "node_modules/@ctrl/tinycolor/package.json": {"name": "@ctrl/tinycolor", "version": "4.1.1"},
            "requirements.txt": "litellm==1.82.8\nrequests==2.31.0\n",
            "rust/Cargo.lock": '[[package]]\nname = "proc-macro1"\nversion = "1.0.107"\n',
        }
        with Folder(files) as root:
            report = scan(root)
            with mock.patch.dict(os.environ, {"PAH_KNOWN_BAD": "0"}):
                off = scan(root)
        found = {(f.path, f.evidence) for f in report.findings if f.rule == compromised.R_COMPROMISED}
        self.assertEqual(found, {("package.json", "nx@21.5.0"), ("package-lock.json", "debug@4.4.2"),
                                 ("node_modules/@ctrl/tinycolor/package.json", "@ctrl/tinycolor@4.1.1"),
                                 ("requirements.txt", "litellm@1.82.8"), ("rust/Cargo.lock", "proc-macro1@1.0.107")})
        self.assertEqual(report.verdict, "block")
        self.assertFalse([f for f in off.findings if f.rule == compromised.R_COMPROMISED])

    def test_a_package_is_not_judged_by_its_own_name(self):
        # scanning chalk's own source at 5.6.1 says nothing: the list is about what a project installs
        with Folder({"package.json": {"name": "chalk", "version": "5.6.1"}, "index.js": "module.exports = 1;\n"}) as root:
            self.assertFalse([f for f in scan(root).findings if f.rule == compromised.R_COMPROMISED])

    def test_good_versions_pass(self):
        with Folder({"package.json": {"name": "app", "dependencies": {"chalk": "5.3.0", "debug": "4.3.4"}},
                     "package-lock.json": {"lockfileVersion": 3, "packages": {
                         "": {"name": "app"}, "node_modules/chalk": {"version": "5.3.0"},
                         "node_modules/debug": {"version": "4.3.4"}}}}) as root:
            self.assertEqual(scan(root).verdict, "pass")


class Guard(unittest.TestCase):
    def check(self, command: str) -> str:
        return guard.check_command(command, str(ROOT), scan_repos=False, record=False).action

    def test_installing_a_listed_release_is_denied(self):
        self.assertEqual(self.check("npm install chalk@5.6.1"), "deny")
        self.assertEqual(self.check("bash -c 'npm i -D debug@4.4.2'"), "deny")
        self.assertEqual(self.check("pip install litellm==1.82.7"), "deny")
        self.assertEqual(self.check("npx -y postmark-mcp"), "deny")
        self.assertEqual(self.check("npm install chalk@5.6.2"), "defer")
        self.assertEqual(self.check("npm install chalk"), "defer")
        self.assertEqual(self.check("pip install 'litellm>=1.82'"), "defer")

    def test_writing_a_listed_release_into_a_manifest_is_denied(self):
        deny = [("package.json", '{"dependencies": {"chalk": "5.6.1"}}'), ("package.json", '    "debug": "4.4.2",\n'),
                ("requirements.txt", "litellm==1.82.7\n"), ("Cargo.lock", '[[package]]\nname = "proc-macro1"\n'
                                                                          'version = "1.0.107"\n')]
        for name, content in deny:
            with self.subTest(name=name, content=content):
                self.assertEqual(guard.check_write(str(ROOT / "x" / name), content).action, "deny")
        for name, content in (("package.json", '{"dependencies": {"chalk": "^5.6.1"}}'), ("notes.md", "chalk@5.6.1")):
            with self.subTest(name=name, content=content):
                self.assertEqual(guard.check_write(str(ROOT / "x" / name), content).action, "defer")


if __name__ == "__main__":
    unittest.main()
