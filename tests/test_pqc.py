"""Post-quantum preparation (0.7): SLH-DSA, shield bundles signed twice, the cryptography inventory and the SSH check."""
from __future__ import annotations

import base64
import copy
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
os.environ["PAH_LANG"] = "en"  # the words these tests look for, whatever the person who runs them speaks

from pah import checkup, guard, pqc, shields, slhdsa  # noqa: E402
from pah.model import Report  # noqa: E402

SEED = bytes(range(48))
# Produced from SEED with this module and with OpenSSL 3.5.7 (deterministic signing); both gave the same bytes.
PUBLIC = "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c"
SIGNATURE_SHA256 = "2298d75c43b71cecf2477f10"  # of the signature over b"abc", first 12 bytes


class SlhDsa(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret, cls.public = slhdsa.keypair(SEED)
        cls.signature = slhdsa.sign(cls.secret, b"abc")

    def test_key_and_signature_match_openssl(self):
        self.assertEqual(self.public.hex(), PUBLIC)
        self.assertEqual(len(self.signature), slhdsa.SIG_BYTES)
        self.assertEqual(slhdsa.SIG_BYTES, 7856)  # FIPS 205, table 2
        self.assertEqual(hashlib.sha256(self.signature).hexdigest()[:24], SIGNATURE_SHA256)

    def test_verify(self):
        self.assertTrue(slhdsa.verify(self.public, b"abc", self.signature))
        self.assertFalse(slhdsa.verify(self.public, b"abd", self.signature))
        self.assertFalse(slhdsa.verify(self.public, b"abc", self.signature, context=b"other"))
        self.assertFalse(slhdsa.verify(self.public, b"abc", self.signature[:-1]))
        self.assertFalse(slhdsa.verify(self.public[:-1], b"abc", self.signature))
        self.assertFalse(slhdsa.verify(self.public, b"abc", b""))

    def test_every_part_of_the_signature_counts(self):
        # the randomizer, a FORS secret, a FORS path, a WOTS chain, an XMSS path and the last byte
        for at in (0, 16, 40, 16 * (1 + 14 * 13) + 5, 16 * (1 + 14 * 13 + 35) + 5, 7855):
            changed = bytearray(self.signature)
            changed[at] ^= 1
            with self.subTest(at=at):
                self.assertFalse(slhdsa.verify(self.public, b"abc", bytes(changed)))


class HybridBundles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret = bytes(range(32)) + slhdsa.keypair(SEED)[0]
        cls.public = bytes.fromhex(shields.public_hex(cls.secret))
        expires = (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cls.bundle = {"format": shields.BUNDLE_FORMAT, "publisher": "test", "issued": "2026-12-22T00:00:00Z",
                      "shields": [{"id": "S-q1", "title": "hijacked release", "reason": "inert test", "action": "deny",
                                   "match": {"package": ["npm:evil-pkg@1.0.0"]}, "expires": expires}]}
        cls.signed = shields.sign_bundle(cls.bundle, cls.secret)

    def setUp(self):
        home = tempfile.TemporaryDirectory(prefix="pah-test-pq-")
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        patch = mock.patch.object(guard, "HOME", self.home)
        patch.start()
        self.addCleanup(patch.stop)

    def refused(self, bundle: dict) -> str:
        with self.assertRaises(shields.ShieldError) as caught:
            shields.verify_bundle(bundle)
        return str(caught.exception)

    def test_both_signatures_are_needed(self):
        key = shields.trust_key(self.public.hex(), "publisher")
        self.assertEqual(self.signed["signature"]["alg"], shields.HYBRID)
        self.assertEqual(shields.verify_bundle(self.signed)["id"], key["id"])
        for field in ("sig", "pq"):  # as if one of the two algorithms had been broken and the other had not
            forged = copy.deepcopy(self.signed)
            raw = bytearray(base64.b64decode(forged["signature"][field]))
            raw[-1] ^= 1
            forged["signature"][field] = base64.b64encode(bytes(raw)).decode()
            with self.subTest(field=field):
                self.assertIn("does not match", self.refused(forged))
        changed = copy.deepcopy(self.signed)
        changed["shields"][0]["action"] = "ask"
        self.assertIn("does not match", self.refused(changed))

    def test_the_post_quantum_half_cannot_be_dropped(self):
        shields.trust_key(self.public.hex(), "publisher")
        for alg in (shields.CLASSICAL, shields.HYBRID):
            stripped = copy.deepcopy(self.signed)
            del stripped["signature"]["pq"]
            stripped["signature"]["alg"] = alg
            with self.subTest(alg=alg):
                self.refused(stripped)

    def test_trusting_only_the_classical_half_does_not_accept_it(self):
        shields.trust_key(self.public[:32].hex(), "publisher")
        self.assertIn("not trusted", self.refused(self.signed))

    def test_key_files(self):
        with mock.patch.object(slhdsa, "keypair", lambda seed=None: (self.secret[32:], self.secret[64:])):
            info = shields.keygen(self.home / "k")
        self.assertEqual(info["alg"], shields.HYBRID)
        self.assertEqual(len(shields.read_secret(self.home / "k")), 96)
        self.assertEqual(shields.read_public(info["public_file"]).hex(), info["public"])
        self.assertEqual(shields.read_public(info["public"]).hex(), info["public"])
        old = shields.keygen(self.home / "old", classical=True)
        self.assertEqual(old["alg"], shields.CLASSICAL)
        self.assertEqual(len(shields.read_secret(self.home / "old")), 32)


def der(oid: str) -> str:
    body = base64.b64encode(bytes.fromhex("3059301306") + bytes.fromhex(oid) + bytes(60)).decode()
    return "\n".join(body[i:i + 64] for i in range(0, len(body), 64))


class Inventory(unittest.TestCase):
    def found(self, name: str, text: str) -> set[tuple[str, str]]:
        return {(u["kind"], u["algorithm"]) for u in pqc.uses(text, name)}

    def test_code(self):
        cases = [
            ("keys.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n", ("signature", "RSA")),
            ("keys.js", "const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });\n", ("signature", "ECDSA")),
            ("dh.ts", "const ecdh = createECDH('secp256k1');\n", ("exchange", "ECDH")),
            ("web.ts", "crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits'])\n", ("exchange", "X25519")),
            ("jwt.py", "jwt.encode(claims, key, algorithm='RS256')\n", ("signature", "RSA")),
            ("main.go", "priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n", ("signature", "ECDSA")),
            ("Main.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n', ("signature", "RSA")),
            ("Enc.cs", "using var ecdh = ECDiffieHellman.Create();\n", ("exchange", "ECDH")),
            ("setup.sh", "ssh-keygen -q -t ed25519 -f key\n", ("signature", "Ed25519")),
            ("tls.go", "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\n", ("ready", "ML-KEM")),
        ]
        for name, text, expected in cases:
            with self.subTest(file=name):
                self.assertEqual(self.found(name, text), {expected})

    def test_words_and_comments_are_not_uses(self):
        for name, text in (("a.py", "# rsa.generate_private_key() is what we used before\n"), ("b.js", "// createECDH('p256')\n"),
                           ("c.py", "NAMES = ['RSA', 'ECDSA', 'Ed25519']\nsha256(data)\n"), ("d.py", "secrets.compare_digest(a, b)\n")):
            with self.subTest(file=name):
                self.assertEqual(self.found(name, text), set())

    def test_server_settings(self):
        self.assertEqual(self.found("nginx.conf", "  ssl_ecdh_curve X25519:prime256v1;\n"), {("exchange", "key exchange without a post-quantum group")})
        self.assertEqual({k for k, _ in self.found("nginx.conf", "  ssl_ecdh_curve X25519MLKEM768:X25519;\n")}, {"ready"})
        self.assertEqual({k for k, _ in self.found("sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")}, {"exchange"})
        self.assertEqual({k for k, _ in self.found("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")}, {"ready"})
        self.assertEqual(self.found("ssh_config", "KexAlgorithms +diffie-hellman-group14-sha1\n"), set())  # added to defaults

    def test_keys_and_certificates(self):
        for oid, expected in (("06092a864886f70d010101", ("signature", "RSA")), ("06072a8648ce3d0201", ("signature", "ECDSA")),
                              ("06032b6570", ("signature", "Ed25519")), ("0609608648016503040312", ("ready", "ML-DSA")),
                              ("0609608648016503040314", ("ready", "SLH-DSA")), ("0609608648016503040402", ("ready", "ML-KEM"))):
            with self.subTest(oid=oid):
                self.assertEqual(self.found("cert.pem", f"-----BEGIN CERTIFICATE-----\n{der(oid)}\n-----END CERTIFICATE-----\n"), {expected})
        self.assertEqual(self.found("id.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 me@host\n"), {("signature", "Ed25519")})

    def test_a_folder(self):
        with tempfile.TemporaryDirectory(prefix="pah-test-pqc-") as folder:
            (Path(folder) / "node_modules").mkdir()
            (Path(folder) / "node_modules" / "x.js").write_text("createECDH('p256')\n", encoding="utf-8")
            (Path(folder) / "a.js").write_text("createECDH('p256')\n", encoding="utf-8")
            (Path(folder) / "b.js").write_text("jwt.sign(x, key, { algorithm: 'ES256' })\n", encoding="utf-8")
            result = pqc.inventory(folder)
            self.assertEqual([u["path"] for u in result["uses"]], ["a.js", "b.js"])  # exchange before signature
            self.assertEqual(result["counts"], {"exchange": 1, "signature": 1, "ready": 0})
            for lang in ("en", "ko"):
                self.assertIn("a.js:1", pqc.render(result, lang))
            done = subprocess.run([sys.executable, "-I", str(ROOT / "pah_entry.py"), "pqc", folder, "--json"], capture_output=True,
                                  text=True, encoding="utf-8", timeout=120)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn('"deprecated_after": 2030', done.stdout)


class SshCheck(unittest.TestCase):
    def run_check(self, kex: str, config: str | None = None) -> list:
        with tempfile.TemporaryDirectory(prefix="pah-test-ssh-") as home:
            if config is not None:
                (Path(home) / ".ssh").mkdir()
                (Path(home) / ".ssh" / "config").write_text(config, encoding="utf-8")
            report = Report(target="this computer")
            done = subprocess.CompletedProcess([], 0, stdout=kex, stderr="")
            with mock.patch.object(checkup, "find", return_value="/usr/bin/ssh"), \
                    mock.patch.object(checkup.subprocess, "run", return_value=done), \
                    mock.patch.object(checkup.Path, "home", return_value=Path(home)):
                checkup.ssh_key_exchange(report)
            return [(f.rule, f.severity, f.line) for f in report.findings]

    def test_client_and_config(self):
        new, old = "curve25519-sha256\nmlkem768x25519-sha256\n", "curve25519-sha256\necdh-sha2-nistp256\n"
        self.assertEqual(self.run_check(new), [])
        self.assertEqual(self.run_check(old), [("PAH-H014", "low", 0)])
        self.assertEqual(self.run_check(new, "Host *\n  KexAlgorithms curve25519-sha256\n"), [("PAH-H014", "low", 2)])
        self.assertEqual(self.run_check(new, "Host *\n  KexAlgorithms +curve25519-sha256\n"), [])
        for line in ("^curve25519-sha256", "-mlkem768x25519-sha256,sntrup761*", "-*mlkem*,*sntrup*"):  # each leaves a classical exchange first
            self.assertEqual(self.run_check(new, f"Host *\n  KexAlgorithms {line}\n"), [("PAH-H014", "low", 2)], line)
        self.assertEqual(self.run_check(new, "Host *\n  KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"), [])
        self.assertEqual(self.run_check(""), [])  # an ssh that does not answer says nothing


if __name__ == "__main__":
    unittest.main()
