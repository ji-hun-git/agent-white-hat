"""The rules of bench/tripwire_coverage.py: which published stealer target reads which decoy, and how an entry is judged."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this

import tripwire_coverage as tc  # noqa: E402


def t(kind, value, note="", checked=True, whole=True):
    return {"kind": kind, "value": value, "note": note, "checked": checked, **({"whole": whole} if kind == "dir" else {})}


def f(path):
    return {"set": "x", "file": path}


def e(name):
    return {"set": "env", "env": name}


class OneSpellingPerPlace(unittest.TestCase):
    def test_the_home_folder_under_its_many_names(self):
        for spelled in ("$HOME/.ssh/id_rsa", "${HOME}/.ssh/id_rsa", "/root/.ssh/id_rsa", "/home/dev/.ssh/id_rsa", "/Users/dev/.ssh/id_rsa",
                        "C:\\Users\\dev\\.ssh\\id_rsa", "%USERPROFILE%\\.ssh\\id_rsa", "~/.ssh/id_rsa/", "/home/*/.ssh/id_rsa"):
            self.assertEqual(tc.norm(spelled), "~/.ssh/id_rsa", spelled)

    def test_other_places_keep_their_names(self):
        self.assertEqual(tc.norm("%APPDATA%\\npm\\npmrc"), "%appdata%/npm/npmrc")
        self.assertEqual(tc.norm("/etc/passwd"), "/etc/passwd")
        self.assertEqual(tc.norm("/"), "/")


class WhatReadsWhat(unittest.TestCase):
    def test_an_exact_file_reads_that_file_and_not_its_neighbour(self):
        self.assertTrue(tc.reads(t("file", "~/.ssh/id_rsa"), f("~/.ssh/id_rsa")))
        self.assertFalse(tc.reads(t("file", "~/.ssh/id_rsa"), f("~/.ssh/id_rsa_old")))
        self.assertFalse(tc.reads(t("file", "$HOME/.aws/credentials"), f("~/.aws/credentials.bak")))

    def test_a_file_written_as_a_pattern_is_a_pattern(self):
        self.assertTrue(tc.reads(t("file", "~/.ssh/id_*"), f("~/.ssh/id_rsa_old")))

    def test_a_folder_reads_what_lies_in_it(self):
        self.assertTrue(tc.reads(t("dir", "~/.ssh/"), f("~/.ssh/deploy.pem")))
        self.assertTrue(tc.reads(t("dir", "~/.config"), f("~/.config/gh/hosts.yml.bak")))
        self.assertFalse(tc.reads(t("dir", "~/.config", "top level only"), f("~/.config/gh/hosts.yml.bak")))
        self.assertFalse(tc.reads(t("dir", "~/.ssh/"), f("~/.aws/credentials.bak")))
        self.assertTrue(tc.reads(t("dir", "/home"), f("~/.aws/credentials.bak")))

    def test_a_folder_that_is_only_named_reads_nothing_by_the_main_rule(self):
        named = t("dir", "~/.aws", whole=False)
        self.assertFalse(tc.reads(named, f("~/.aws/credentials.bak")))
        self.assertTrue(tc.reads(named, f("~/.aws/credentials.bak"), named=True))
        self.assertEqual(tc.judge({"targets": [named]}, [f("~/.aws/credentials.bak")])[0], "open")
        self.assertEqual(tc.judge({"targets": [named]}, [f("~/.aws/credentials.bak")], named=True)[0], "read")
        self.assertEqual(tc.judge({"targets": [named]}, [f("~/.ssh/deploy.pem")])[0], "not read")

    def test_a_pattern_stays_inside_its_folder(self):
        self.assertTrue(tc.reads(t("glob", "~/.ssh/id_*"), f("~/.ssh/id_ed25519_backup")))
        self.assertFalse(tc.reads(t("glob", "~/.ssh/id_*"), f("~/.ssh/deploy.pem")))
        self.assertFalse(tc.reads(t("glob", "~/*"), f("~/.ssh/deploy.pem")))
        self.assertTrue(tc.reads(t("glob", "~/**/*.pem"), f("~/.ssh/deploy.pem")))
        self.assertTrue(tc.reads(t("glob", "/home/*/.aws/*"), f("~/.aws/credentials-prod")))

    def test_a_search_by_name_finds_names_folders_and_path_ends(self):
        walk = t("walk", "root=/; names=id_rsa*,*.pem,.env*")
        self.assertTrue(tc.reads(walk, f("~/.ssh/id_rsa_old")))
        self.assertTrue(tc.reads(walk, f("~/.ssh/deploy.pem")))
        self.assertTrue(tc.reads(walk, f("~/.env.production")))
        self.assertFalse(tc.reads(walk, f("~/.aws/credentials.bak")))
        self.assertFalse(tc.reads(t("walk", "root=~; names=.env"), f("~/.env.production")))
        self.assertTrue(tc.reads(t("walk", "root=~; names=.ssh"), f("~/.ssh/deploy.pem")))
        self.assertTrue(tc.reads(t("walk", "root=~; names=.aws/credentials"), f("~/.aws/credentials")))
        self.assertFalse(tc.reads(t("walk", "root=~; names=.aws/credentials"), f("~/.aws/credentials.bak")))
        self.assertFalse(tc.reads(t("walk", "root=/var/www; names=.env*"), f("~/.env.production")))

    def test_a_value_may_name_several_places(self):
        several = t("file", "~/.npmrc, .npmrc, ~/.yarnrc (and ~/.bunfig.toml)")
        self.assertTrue(tc.reads(several, f("~/.npmrc")))
        self.assertFalse(tc.reads(several, f("~/.npmrc.bak")))
        self.assertEqual(tc.places("~/.bash_history, ~/.zsh_history (and ~/.node_repl_history, ~/.mysql_history)"), ["~/.bash_history", "~/.zsh_history"])
        self.assertTrue(tc.reads(t("glob", "/.env, /.env.local, **/.env.production"), f("~/.env.production")))
        self.assertTrue(tc.reads(t("dir", "~/.config/gcloud (%APPDATA%\\gcloud on Windows)"), f("~/.config/gcloud/service-account-key.json")))
        self.assertTrue(tc.reads(t("dir", "~/Library/Application Support/Exodus/"), f("~/Library/Application Support/Exodus/seed.seco")))

    def test_where_a_search_starts(self):
        self.assertTrue(tc.reaches("~/.ssh/x", "CWD, parent directories, /opt, /home"))
        self.assertTrue(tc.reaches("~/.ssh/x", "common folders (/etc, home folders, /opt, /tmp)"))
        self.assertTrue(tc.reaches("~/.ssh/x", "target file system"))
        self.assertFalse(tc.reaches("~/.ssh/x", "the victim's repositories on GitHub (not the local disk)"))
        self.assertFalse(tc.reaches("~/.ssh/x", ". (workspace)"))
        self.assertFalse(tc.reaches("~/.ssh/x", "%APPDATA%,%LOCALAPPDATA%"))
        self.assertIsNone(tc.reaches("~/.ssh/x", "not stated"))
        self.assertIsNone(tc.reaches("~/.ssh/x", "<scan_paths setting>"))
        self.assertTrue(tc.reads(t("walk", "root=/etc,/home,/opt; names=*.pem"), f("~/.ssh/deploy.pem")))
        self.assertFalse(tc.reads(t("walk", "root=not stated; names=.env.*"), f("~/.env.production")))
        self.assertEqual(tc.judge({"targets": [t("walk", "root=not stated; names=.env.*")]}, [f("~/.env.production")])[0], "open")
        self.assertEqual(tc.judge({"targets": [t("scanner", "root=. (workspace); tool=regex")]}, [f("~/.env.production")])[0], "not read")
        self.assertTrue(tc.reads(t("env-name", "*env*,*TOKEN* (case-insensitive)"), e("BACKUP_GITHUB_TOKEN")))

    def test_a_listing_opens_no_file(self):
        self.assertFalse(tc.reads(t("list", "~/.ssh/"), f("~/.ssh/id_rsa_old")))

    def test_a_scanner_reads_every_file_under_its_root(self):
        self.assertTrue(tc.reads(t("scanner", "root=~; tool=trufflehog"), f("~/.kube/config.bak")))
        self.assertFalse(tc.reads(t("scanner", "root=/tmp/repo; tool=trufflehog"), f("~/.kube/config.bak")))
        self.assertFalse(tc.reads(t("scanner", "root=~; tool=trufflehog"), e("STAGING_API_KEY")))

    def test_the_environment(self):
        self.assertTrue(tc.reads(t("env-all", ""), e("STAGING_API_KEY")))
        self.assertFalse(tc.reads(t("env-all", ""), f("~/.env")))
        self.assertTrue(tc.reads(t("env-name", "GITHUB_TOKEN, *TOKEN*"), e("BACKUP_GITHUB_TOKEN")))
        self.assertFalse(tc.reads(t("env-name", "GITHUB_TOKEN,NPM_TOKEN"), e("BACKUP_GITHUB_TOKEN")))

    def test_commands_and_stores_read_no_decoy(self):
        for kind, value in (("command", "gh auth token"), ("store", "macOS Keychain"), ("cloud-metadata", "169.254.169.254"),
                            ("unspecified", "ssh keys"), ("agent-prompt", "find wallet files")):
            self.assertFalse(tc.reads(t(kind, value), f("~/.ssh/id_rsa")))


class HowAnEntryIsJudged(unittest.TestCase):
    DECOYS = [f("~/.ssh/id_rsa_old"), e("STAGING_API_KEY")]

    def test_read_open_and_not_read(self):
        self.assertEqual(tc.judge({"targets": [t("dir", "~/.ssh")]}, self.DECOYS), ("read", ["~/.ssh/id_rsa_old"]))
        self.assertEqual(tc.judge({"targets": [t("file", "~/.ssh/id_rsa")]}, self.DECOYS)[0], "not read")
        self.assertEqual(tc.judge({"targets": [t("file", "~/.ssh/id_rsa"), t("unspecified", "cloud keys")]}, self.DECOYS)[0], "open")
        self.assertEqual(tc.judge({"targets": [t("agent-prompt", "find secrets")]}, self.DECOYS)[0], "open")

    def test_an_unchecked_target_counts_only_when_asked(self):
        entry = {"targets": [t("dir", "~/.ssh", checked=False)]}
        self.assertEqual(tc.judge(entry, self.DECOYS)[0], "not read")
        self.assertEqual(tc.judge(entry, self.DECOYS, unchecked=True)[0], "read")

    def test_the_measurement_adds_up(self):
        corpus = [
            {"id": "a", "dev_credentials": True, "venue": "package", "family": "one", "targets": [t("dir", "~/.ssh"), t("env-all", "")],
             "behaviors": {"validates_tokens": True, "wipes_or_destroys": None, "encoding_before_sending": "base64"}},
            {"id": "a2", "dev_credentials": True, "venue": "package", "family": "one", "targets": [t("env-all", "")], "behaviors": {}},
            {"id": "b", "dev_credentials": True, "venue": "agent", "targets": [t("file", "~/.ssh/id_rsa")], "behaviors": {}},
            {"id": "c", "dev_credentials": False, "venue": "workstation", "targets": [t("store", "Chrome")], "behaviors": {}},
            {"id": "d", "dev_credentials": True, "venue": "ci", "targets": [t("env-all", "")], "behaviors": {}},
        ]
        spec = {"policies": {"default-vacated": ["default"], "non-colliding": ["sibling", "env"]},
                "decoys": [{"set": "default", "file": "~/.ssh/id_rsa"}, {"set": "sibling", "file": "~/.ssh/id_rsa_old"}, {"set": "env", "env": "STAGING_API_KEY"}]}
        r = tc.measure(corpus, spec)
        cover = r["coverage"]
        self.assertEqual((cover["default-vacated"]["on a developer's machine"]["k"], cover["default-vacated"]["on a developer's machine"]["n"]), (2, 3))
        self.assertEqual((cover["non-colliding"]["on a developer's machine"]["k"], cover["non-colliding"]["on a developer's machine"]["n"]), (2, 3))
        self.assertEqual(cover["non-colliding"]["all entries"]["n"], 5)
        self.assertEqual(cover["non-colliding"]["takes developer credentials"]["n"], 4)
        self.assertEqual(cover["non-colliding"]["- agent"]["k"], 0)
        self.assertEqual((cover["non-colliding"]["ci"]["k"], cover["non-colliding"]["ci"]["n"]), (1, 1))
        self.assertEqual(cover["non-colliding"]["- one entry per family"]["n"], 2)
        self.assertEqual(r["shapes"]["exact_files_only"]["k"], 1)
        self.assertEqual(r["behaviors"]["validates_tokens"], {"yes": 1, "stated": 1, "of": 3})
        self.assertEqual(r["order_non_colliding"][0], ("STAGING_API_KEY", 2))
        self.assertEqual([x["entries"] for x in r["per_decoy"]], [2, 1, 2])  # the whole ~/.ssh also reads the default name
        self.assertEqual(r["most_named"], [{"file": "~/.ssh/id_rsa", "entries": 1, "decoy_there": True}])
        self.assertEqual(r["file_or_variable"]["non-colliding"], {"a_file": 1, "a_variable": 2, "variables_only": 1, "of": 3})
        self.assertEqual(r["split"]["design"] + r["split"]["test"], 3)

    def test_one_entry_per_family_keeps_the_fullest(self):
        a = {"id": "a", "family": "one", "targets": [t("env-all", "")]}
        b = {"id": "b", "family": "one", "targets": [t("env-all", ""), t("file", "~/.npmrc")]}
        c = {"id": "c", "targets": []}
        self.assertEqual([e["id"] for e in tc.one_per_family([a, b, c], False)], ["b", "c"])


if __name__ == "__main__":
    unittest.main()
