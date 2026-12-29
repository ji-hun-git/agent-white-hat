"""The held-out count of decoys read (bench/tripwire_heldout.py): what counts as naming a decoy, and how samples are judged."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bench"))

import tripwire_heldout as th  # noqa: E402

SPEC, FILES, FOLDERS = th.spec_and_places()
EVERYTHING = th.policies_of(SPEC)["everything"]
NOTHING = {"files": set(), "folders": set(), "env": False, "env_any": False, "names_keys": False}


class Spelled(unittest.TestCase):
    def test_a_path_of_several_folders_is_told_by_itself(self):
        self.assertTrue(th.spelled("x = base + '/.aws/credentials'", "~/.aws/credentials"))
        self.assertTrue(th.spelled("type %userprofile%/.kube/config", "~/.kube/config"))

    def test_one_name_needs_the_home_folder_before_it(self):
        self.assertTrue(th.spelled("cat ~/.npmrc", "~/.npmrc"))
        self.assertTrue(th.spelled("cat $home/.netrc", "~/.netrc"))
        self.assertFalse(th.spelled("read('.npmrc')", "~/.npmrc"))

    def test_a_longer_name_is_another_file(self):
        self.assertFalse(th.spelled("cat ~/.npmrc.bak", "~/.npmrc"))
        self.assertFalse(th.spelled("x/.aws/credentials-prod", "~/.aws/credentials"))
        self.assertFalse(th.spelled("x/.ssh/id_rsa_old", "~/.ssh/id_rsa"))
        self.assertFalse(th.spelled("x/.ssh/id_rsa.pub", "~/.ssh/id_rsa"))

    def test_a_full_stop_that_ends_a_sentence_is_not_part_of_the_name(self):
        self.assertTrue(th.spelled("it reads ~/.aws/credentials.", "~/.aws/credentials"))


class Seen(unittest.TestCase):
    def test_a_path_joined_from_the_home_folder(self):
        one = th.seen_in("data = (Path.home() / '.aws' / 'credentials').read_text()", FILES, FOLDERS)
        self.assertEqual(one["files"], {"~/.aws/credentials"})
        self.assertTrue(one["names_keys"])

    def test_backslashes_and_capitals(self):
        one = th.seen_in("p = base + '\\\\.Docker\\\\config.json'", FILES, FOLDERS)
        self.assertEqual(one["files"], {"~/.docker/config.json"})

    def test_the_environment_whole_and_the_copy_for_a_child(self):
        self.assertTrue(th.seen_in("body = JSON.stringify(process.env)", FILES, FOLDERS)["env"])
        copy = th.seen_in("child = run(cmd, env=os.environ.copy())", FILES, FOLDERS)
        self.assertTrue(copy["env_any"])
        self.assertFalse(copy["env"])

    def test_one_variable_is_not_the_environment(self):
        one = th.seen_in("port = process.env.PORT", FILES, FOLDERS)
        self.assertFalse(one["env"] or one["env_any"] or one["files"])

    def test_plain_code_names_nothing(self):
        one = th.seen_in("def add(a, b):\n    return a + b\n", FILES, FOLDERS)
        self.assertEqual(one, NOTHING)


class Verdict(unittest.TestCase):
    def test_a_named_decoy_is_read(self):
        self.assertEqual(th.verdict({**NOTHING, "files": {"~/.npmrc"}}, EVERYTHING, False), ("read", ["~/.npmrc"], ""))

    def test_the_environment_reads_every_variable_decoy(self):
        v, read, _ = th.verdict({**NOTHING, "env": True}, EVERYTHING, False)
        self.assertEqual(v, "read")
        self.assertEqual(len(read), 5)

    def test_a_copy_for_a_child_reads_nothing(self):
        self.assertEqual(th.verdict({**NOTHING, "env_any": True}, EVERYTHING, False)[0], "not read")

    def test_a_folder_gone_through_is_open_not_read(self):
        self.assertEqual(th.verdict({**NOTHING, "folders": {"~/.ssh"}}, EVERYTHING, False), ("open", [], "a folder"))

    def test_a_folder_holds_no_decoy_of_another_policy(self):
        variables = th.policies_of(SPEC)["only env"]
        self.assertEqual(th.verdict({**NOTHING, "folders": {"~/.ssh"}}, variables, False)[0], "not read")

    def test_hidden_code_is_open(self):
        self.assertEqual(th.verdict(NOTHING, EVERYTHING, True), ("open", [], "hidden code"))
        self.assertEqual(th.verdict(NOTHING, EVERYTHING, False), ("not read", [], ""))

    def test_a_file_of_a_candidate_reads_no_decoy_fixed_before(self):
        found = {**NOTHING, "files": {"~/.codex/auth.json"}}
        self.assertEqual(th.verdict(found, EVERYTHING, False)[0], "not read")
        self.assertEqual(th.verdict(found, th.policies_of(SPEC)["candidate: ai tools"], False)[0], "read")


class Sample(unittest.TestCase):
    def test_documentation_is_left_out_except_in_a_skill(self):
        files = {"README.md": b"Put your token in ~/.npmrc\n", "index.js": b"module.exports = 1\n"}
        self.assertEqual(th.read_sample("npm/malicious_intent", files, FILES, FOLDERS)["files"], set())
        self.assertEqual(th.read_sample("ai-skills/malicious_intent", files, FILES, FOLDERS)["files"], {"~/.npmrc"})

    def test_the_same_code_under_another_name_has_the_same_digest(self):
        a = th.read_sample("npm/malicious_intent", {"index.js": b"const v = 12;\nrun(v)\n"}, FILES, FOLDERS)
        b = th.read_sample("npm/malicious_intent", {"index.js": b"const v = 993;\n\nrun(v)\n"}, FILES, FOLDERS)
        c = th.read_sample("npm/malicious_intent", {"index.js": b"const w = 12;\nrun(w)\n"}, FILES, FOLDERS)
        self.assertEqual(a["code"], b["code"])
        self.assertNotEqual(a["code"], c["code"])

    def test_a_row_keeps_verdicts_and_no_text(self):
        found = th.read_sample("pypi/malicious_intent", {"setup.py": b"import os, json\nbody = json.dumps(dict(os.environ))\n"}, FILES, FOLDERS)
        row = th.row_of({"set": "pypi/malicious_intent", "package": "p"}, found, SPEC)
        self.assertTrue(row["takes"] and row["env"])
        self.assertEqual(row["verdicts"]["only env"]["verdict"], "read")
        self.assertEqual(row["verdicts"]["only sibling"]["verdict"], "not read")
        self.assertNotIn("environ", str(row))


class Measure(unittest.TestCase):
    def rows(self):
        def row(i, verdict, takes=True, said=True, code=None):
            v = {"verdict": verdict, **({"open": "hidden code"} if verdict == "open" else {})}
            return {"set": "npm/malicious_intent", "package": f"p{i}", "takes": takes, "scanner_said_takes": said, "scanner_said_hidden": False,
                    "env": verdict == "read", "env_any": verdict == "read", "names": [], "goes_through": [], "code": code or f"c{i}",
                    "verdicts": {p: dict(v) for p in th.policies_of(SPEC)}}
        return [row(1, "read"), row(2, "read", code="c1"), row(3, "open"), row(4, "not read", takes=False, said=False),
                {"set": "npm/malicious_intent", "package": "p5", "error": "ValueError"}]

    def test_counts_and_denominators(self):
        m = th.measure(self.rows())
        self.assertEqual((m["samples"], m["left_out"]), (5, 1))
        every = m["coverage"]["packages"]["every sample"]
        self.assertEqual((every["n"], every["distinct_code"]), (4, 3))
        x = every["policies"]["everything"]
        self.assertEqual((x["k"], x["n"], x["open_hidden"], x["once"]["k"], x["once"]["n"]), (2, 4, 1, 1, 3))
        self.assertEqual(m["coverage"]["packages"][th.OVER[1]]["n"], 3)
        self.assertEqual(m["coverage"]["packages"][th.OVER[2]]["policies"]["everything"]["k"], 2)
        self.assertEqual(m["coverage"]["pypi/malicious_intent"]["every sample"]["n"], 0)


if __name__ == "__main__":
    unittest.main()
