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
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)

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

    def test_every_lockfile_format_finds_a_listed_release(self):
        pnpm_v5 = ("lockfileVersion: 5.4\n\npackages:\n\n  /chalk/5.6.1:\n    resolution: {integrity: x}\n\n"
                   "  /@ctrl/tinycolor/4.1.1:\n    dev: true\n\n  /react-dom/18.2.0_react@18.2.0:\n    dev: false\n")
        pnpm_v6 = ("lockfileVersion: '6.0'\n\npackages:\n\n  /chalk@5.6.1:\n    resolution: {integrity: x}\n\n"
                   "  /@ctrl/tinycolor@4.1.1:\n    dev: true\n\n  /react-dom@18.2.0(react@18.2.0):\n    dev: false\n")
        pnpm_v9 = ("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      chalk:\n"
                   "        specifier: ^5.6.0\n        version: 5.6.1\n\npackages:\n\n  chalk@5.6.1:\n"
                   "    resolution: {integrity: x}\n\n  '@ctrl/tinycolor@4.1.1':\n    resolution: {}\n")
        toml = '[[package]]\nname = "{}"\nversion = "{}"\ndescription = "x"\n'
        cases = {
            "package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {"chalk": {
                "version": "5.6.1", "dependencies": {"debug": {"version": "4.4.2"}}}}}),
            "npm-shrinkwrap.json": json.dumps({"lockfileVersion": 3, "packages": {
                "": {"name": "app"}, "node_modules/a/node_modules/debug": {"version": "4.4.2"}}}),
            "yarn.lock": '# yarn lockfile v1\n\nchalk@^5.6.0:\n  version "5.6.1"\n  resolved "https://x/c.tgz"\n',
            "pnpm-lock.yaml": pnpm_v5, "pnpm-lock.yaml ": pnpm_v6, "pnpm-lock.yaml  ": pnpm_v9,
            "poetry.lock": toml.format("litellm", "1.82.7"), "uv.lock": "version = 1\n\n" + toml.format("litellm", "1.82.7"),
            "pdm.lock": toml.format("LiteLLM", "1.82.7"),
            "Pipfile.lock": json.dumps({"_meta": {}, "default": {}, "develop": {"litellm": {"version": "==1.82.7"}}}),
            "requirements-dev.txt": "litellm[proxy]==1.82.7 \\\n    --hash=sha256:abc\n",
            "constraints.txt": "litellm==1.82.7\n", "requirements.in": "litellm == 1.82.7\n",
            "Cargo.lock": "version = 3\n\n" + toml.format("proc-macro1", "1.0.107"),
            "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    strutil-core (1.0.1)\n      json (>= 2.0)\n",
        }
        for name, text in cases.items():
            with self.subTest(name=name.strip(), text=text[:40]):
                hits = {(n, v) for eco, n, v, _ in pins_in(name.strip(), text) if compromised.lookup(eco, n, v)}
                self.assertTrue(hits)
        self.assertEqual({p[1:3] for p in pins_in("pnpm-lock.yaml", pnpm_v5)},
                         {("chalk", "5.6.1"), ("@ctrl/tinycolor", "4.1.1"), ("react-dom", "18.2.0")})
        self.assertEqual({p[1:3] for p in pins_in("pnpm-lock.yaml", pnpm_v6)},
                         {("chalk", "5.6.1"), ("@ctrl/tinycolor", "4.1.1"), ("react-dom", "18.2.0")})

    def test_lines_are_counted_from_the_start_of_the_file(self):
        text = "".join(f'"pkg-{i}@^1.0.0":\n  version "1.0.{i}"\n  resolved "https://x/p.tgz"\n\n' for i in range(50))
        self.assertEqual([p[3] for p in pins_in("yarn.lock", text)], [1 + 4 * i for i in range(50)])
        gosum = "".join(f"example.com/m{i} v1.0.{i} h1:x=\nexample.com/m{i} v1.0.{i}/go.mod h1:y=\n" for i in range(20))
        self.assertEqual([p[3] for p in pins_in("go.sum", gosum)], [1 + 2 * i for i in range(20)])
        pairs = "".join(f'    "pkg-{i}": "1.0.{i}",\n' for i in range(30))
        self.assertEqual([p[4] for p in compromised.manifest_pins("package.json", pairs)], list(range(1, 31)))
        whole = json.dumps({"name": "x", "dependencies": {f"pkg-{i}": f"1.0.{i}" for i in range(30)}}, indent=2)
        self.assertEqual([p[4] for p in compromised.manifest_pins("package.json", whole)], list(range(4, 34)))

    def test_large_lockfiles_are_fast(self):
        # Each pin's line used to be counted from the top of the file: 25 s for a 6 MB yarn.lock, a minute for go.sum.
        cases = [("yarn.lock", "".join(f'"pkg-{i}@^1.0.0":\n  version "1.0.{i}"\n  resolved "https://registry.yarnpkg.com/'
                                       f'pkg-{i}/-/pkg-{i}-1.0.{i}.tgz#{"0" * 40}"\n  integrity sha512-{"A" * 86}==\n\n'
                                       for i in range(20_000))),
                 ("pnpm-lock.yaml", "packages:\n\n" + "".join(f"  pkg-{i}@1.0.{i}:\n    resolution: {{integrity: "
                                                                f"sha512-{'A' * 86}==}}\n\n" for i in range(20_000))),
                 ("go.sum", "".join(f"github.com/org/mod{i} v1.0.{i} h1:{'A' * 43}=\n" for i in range(40_000))),
                 ("requirements.txt", "".join(f"pkg-{i}==1.0.{i} --hash=sha256:{'0' * 64}\n" for i in range(40_000)))]
        for name, text in cases:
            started = time.monotonic()
            pins = pins_in(name, text)
            with self.subTest(name=name, size=len(text)):
                self.assertGreaterEqual(len(pins), 20_000)
                self.assertLess(time.monotonic() - started, 3)
        started = time.monotonic()
        compromised.manifest_pins("package.json", json.dumps({"dependencies": {f"p{i}": f"1.0.{i}" for i in range(50_000)}}))
        self.assertLess(time.monotonic() - started, 3)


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

    def test_every_install_form_is_read(self):
        bad = ["npm exec chalk@5.6.1", "npm x chalk@5.6.1", "npm exec -- chalk@5.6.1", "npx -p chalk@5.6.1 chalk",
               "npx --package=chalk@5.6.1 chalk", "pnpm dlx chalk@5.6.1", "yarn dlx chalk@5.6.1", "bunx chalk@5.6.1",
               "pnpm add chalk@5.6.1", "yarn global add chalk@5.6.1", "bun add chalk@5.6.1", "npm.cmd install chalk@5.6.1",
               "npx.cmd chalk@5.6.1", '& "C:\\Program Files\\nodejs\\npm.cmd" install chalk@5.6.1',
               "uv tool install litellm==1.82.7", "uv tool install ruff --with litellm==1.82.7",
               "uv tool run litellm@1.82.7", "uvx litellm@1.82.7", "uvx --from litellm==1.82.7 litellm",
               "uvx --with litellm==1.82.7 ruff", "uv.exe pip install litellm==1.82.7", "pip3.12 install litellm==1.82.7",
               "uv add litellm==1.82.7", "pipx install black litellm==1.82.7", "pipx run --spec litellm==1.82.7 litellm",
               "poetry add litellm@1.82.7", "pdm add litellm==1.82.7", "cargo install proc-macro1 --version 1.0.107",
               "cargo install --vers=1.0.107 proc-macro1", "cargo install proc-macro1@1.0.107",
               "cargo add proc-macro1@=1.0.107", "gem install strutil-core -v 1.0.1", "gem install strutil-core -v=1.0.1",
               "gem install strutil-core --version 1.0.1", "gem install strutil-core:1.0.1",
               "gem install strutil-core -v '= 1.0.1'", "gem install strutil-core --version='= 1.0.1'",
               "npm isntall chalk@5.6.1", "npm instal chalk@5.6.1", "npm it chalk@5.6.1", "bun x chalk@5.6.1",
               "npm create mastra@1.13.1", "npm init mastra@1.13.1 my-app", "yarn create mastra@1.13.1",
               "pnpm create mastra@1.13.1", "bun create mastra@1.13.1"]
        fine = ["npm install chalk@5.6.2", "npm view chalk@5.6.1", "npm exec tsc", "npx -p typescript tsc",
                "uv add -p 3.12 requests==2.32.5", "uvx ruff check .", "poetry add litellm@^1.82", 'pdm add "litellm>=1.82"',
                "cargo add proc-macro1@1.0.107", "cargo install ripgrep", "cargo install proc-macro1 --version ^1.0",
                "gem install strutil-core", "gem install strutil-core -v '~> 1.0'", "gem list strutil-core",
                "cargo build", "pip install -r requirements.txt", "npm init", "npm init -y", "pnpm init",
                "npm create vite@latest my-app -- --template react", "pnpm create mastra@1.13.2", "bun create user/repo",
                'git commit -m "run npm in CI and bun in Docker"']
        for command in bad:
            with self.subTest(command=command):
                self.assertEqual(self.check(command), "deny")
        for command in fine:
            with self.subTest(command=command):
                self.assertEqual(self.check(command), "defer")

    def test_what_each_install_names(self):
        from pah.names import names_in_command
        from pah.shields import installs

        self.assertEqual(installs("uvx --from litellm==1.82.7 litellm"), [("pypi", "litellm", "1.82.7")])  # the word after it is a program of that package
        self.assertEqual(installs("npx -p typescript tsc"), [("npm", "typescript", None)])
        self.assertEqual(installs("cargo add proc-macro1@1.0.107 serde"),  # a caret range: no exact version
                         [("crates", "proc-macro1", None), ("crates", "serde", None)])
        self.assertEqual(installs("gem install a b -v 1.0"), [("rubygems", "a", "1.0"), ("rubygems", "b", "1.0")])
        self.assertEqual(installs("npx create-react-app my-app"), [("npm", "create-react-app", None)])
        self.assertEqual(installs("npm init @usr/thing@2 && npm create @usr"),  # npm init runs the initializer package
                         [("npm", "@usr/create-thing", "2"), ("npm", "@usr/create", None)])
        self.assertEqual(installs("gem install x -v '~> 1.0'"), [("rubygems", "x", "~> 1.0")])
        self.assertIn(("pypi", "reqeusts"), names_in_command("uv tool install ruff --with reqeusts"))
        self.assertEqual(names_in_command("echo done && ls"), [])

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
