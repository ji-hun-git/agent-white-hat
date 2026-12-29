"""`pah pqc --server` and `--cbom`: servers on this computer that answer well, oddly, slowly or not at all."""
import contextlib
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the state of the person running the tests
os.environ["PAH_LANG"] = "en"  # the words these tests look for, whatever the person who runs them speaks
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pah import cli, pqc, pqserver  # noqa: E402


def groups_of(hello: bytes) -> list[int]:
    at = hello.index(b"\x00\x0a", 100)
    while True:  # the extension's number, then a length that holds a list of the length it says
        size, inner = struct.unpack(">HH", hello[at + 2:at + 6])
        if size == inner + 2:
            return list(struct.unpack(f">{inner // 2}H", hello[at + 6:at + 6 + inner]))
        at = hello.index(b"\x00\x0a", at + 1)


def record(body: bytes, kind: int = 22) -> bytes:
    return bytes([kind]) + b"\x03\x03" + struct.pack(">H", len(body)) + body


def hello(group: int | None, retry: bool = True, version: int = 0x0304) -> bytes:
    ext = b""
    if version == 0x0304:
        ext += struct.pack(">HHH", 43, 2, version)
    if group is not None:
        data = struct.pack(">H", group) + (b"" if retry else struct.pack(">H", 4) + b"\0" * 4)
        ext += struct.pack(">HH", 51, len(data)) + data
    body = b"\x03\x03" + (pqserver.RETRY if retry else b"\x11" * 32) + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack(">H", len(ext)) + ext
    return record(b"\x02" + len(body).to_bytes(3, "big") + body)


REFUSED = record(b"\x02\x28", 21)


def picks(*known: int):
    """A server that knows these groups, the one it likes best first."""
    def answer(sock, data):
        asked = groups_of(data)
        sock.sendall(next((hello(g) for g in known if g in asked), REFUSED))
    return answer


def ssh(kex: str, before: bytes = b""):
    def answer(sock, data):
        lists = b"".join(struct.pack(">I", len(x)) + x for x in (kex.encode(), b"ssh-ed25519,rsa-sha2-512"))
        body = b"\x14" + b"\0" * 16 + lists + b"\0" * 60
        sock.sendall(before + b"SSH-2.0-Test_1.0\r\n" + struct.pack(">IB", len(body) + 5, 4) + body + b"\0" * 4)
    return answer


class Server:
    def __init__(self, answer, speaks_first=False):
        self.answer, self.first, self.seen = answer, speaks_first, []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn, contextlib.suppress(OSError):
                data = conn.recv(65_536)
                self.seen.append(data)
                self.answer(conn, data)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()


class Tls(unittest.TestCase):
    def ask(self, answer, seconds=5.0, scheme=""):
        with Server(answer) as s:
            return pqserver.check(f"{scheme}127.0.0.1:{s.port}", seconds), s.seen

    def test_what_a_server_prefers(self):
        for known, state, exchange in (((0x11EC, 0x1D), "preferred", "X25519MLKEM768"), ((0x11ED,), "preferred", "SecP384r1MLKEM1024"),
                                       ((0x1D, 0x11EC), "offered", "X25519"), ((0x1D, 0x17), "missing", "X25519")):
            row, seen = self.ask(picks(*known))
            self.assertEqual((row["state"], row["exchange"], row["version"]), (state, exchange, "TLS 1.3"), known)
            self.assertEqual(len(seen), 1 if state == "preferred" else 2)

    def test_the_first_message_holds_no_key_and_no_literal_address(self):
        _, seen = self.ask(picks(0x11EC))
        self.assertIn(b"\x00\x33\x00\x02\x00\x00", seen[0])  # key_share, empty
        self.assertNotIn(b"127.0.0.1", seen[0])
        self.assertIn(b"shop.example", pqserver.client_hello("shop.example", [0x11EC]))

    def test_a_server_that_stops_at_tls_1_2(self):
        row, _ = self.ask(lambda s, d: s.sendall(hello(None, retry=False, version=0x0303)))
        self.assertEqual((row["state"], row["version"]), ("missing", "TLS 1.2"))
        self.assertIn("no post-quantum", pqserver.render([row]))

    def test_split_into_many_small_records(self):
        def answer(sock, data):
            whole = hello(0x11EC)[5:]
            for i in range(0, len(whole), 7):
                sock.sendall(record(whole[i:i + 7]))
        self.assertEqual(self.ask(answer)[0]["state"], "preferred")

    def test_what_is_not_an_answer_is_never_called_safe(self):
        for answer in (lambda s, d: s.sendall(REFUSED), lambda s, d: s.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n"), lambda s, d: None, lambda s, d: s.sendall(record(b"\x02\x00\x00\x03abc")),
                       lambda s, d: s.sendall(record(b"\x01" + b"\0" * 60)), lambda s, d: s.sendall(hello(None)), lambda s, d: s.sendall(b"\x16\x03\x03\xff\xff" + b"\0" * 70_000),
                       lambda s, d: s.sendall(record(b"\x02\x7f\xff\xff" + b"\0" * 16_000) * 6)):
            row, _ = self.ask(answer, 2.0)
            self.assertEqual(row["state"], "unknown")
            self.assertTrue(row["why"])

    def test_a_slow_server_does_not_hold_the_check(self):
        def drip(sock, data):
            for byte in hello(0x11EC):
                sock.sendall(bytes([byte]))
                time.sleep(0.2)
        started = time.monotonic()
        row, _ = self.ask(drip, 1.0)
        self.assertEqual(row["state"], "unknown")
        self.assertLess(time.monotonic() - started, 3)


class Ssh(unittest.TestCase):
    def ask(self, kex, before=b""):
        with Server(ssh(kex, before)) as s:
            return pqserver.check(f"ssh://127.0.0.1:{s.port}", 5)

    def test_lists(self):
        for kex, state, exchange in (("mlkem768x25519-sha256,curve25519-sha256,ext-info-s", "preferred", "mlkem768x25519-sha256"),
                                     ("curve25519-sha256,sntrup761x25519-sha512", "offered", "sntrup761x25519-sha512"),
                                     ("curve25519-sha256,kex-strict-s-v00@openssh.com", "missing", "curve25519-sha256")):
            row = self.ask(kex, b"Welcome\r\n")
            self.assertEqual((row["state"], row["exchange"], row["version"]), (state, exchange, "SSH-2.0-Test_1.0"))
            self.assertEqual(row["host_keys"], ["ssh-ed25519", "rsa-sha2-512"])

    def test_text_from_a_server_cannot_steer_the_terminal(self):
        out = pqserver.render([self.ask("curve25519\x1b[2Jevil")])
        self.assertNotIn("\x1b", out)


class Names(unittest.TestCase):
    def test_what_people_type(self):
        for typed, want in (("example.com", ("tls", "example.com", 443)), ("https://user:pw@example.com:8443/a?b=c", ("tls", "example.com", 8443)), ("ssh://git@github.com/x/y", ("ssh", "github.com", 22)),
                            ("example.com:22", ("ssh", "example.com", 22)), ("[::1]:8443", ("tls", "::1", 8443)), ("한글.example", ("tls", "xn--bj0bj06e.example", 443))):
            self.assertEqual(pqserver.where(typed), want, typed)
        for typed in ("", "http://example.com", "exa mple.com", "example.com:99999999", "file:///etc/passwd", "a" * 300 + ".com"):
            row = pqserver.check(typed, 1)
            self.assertEqual(row["state"], "unknown", typed)

    def test_command(self):
        with Server(picks(0x1D)) as s, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["pqc", "--server", f"127.0.0.1:{s.port}", "--json"]), 0)
        self.assertEqual(json.loads(out.getvalue())["servers"][0]["state"], "missing")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["pqc", "somewhere", "--server", "127.0.0.1:1"]), 2)


class Cbom(unittest.TestCase):
    def test_bill_of_materials(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.py").write_text("k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nz = x25519.X25519PrivateKey.generate()\n", encoding="utf-8")
            Path(folder, "b.go").write_text("k := \"ML-KEM-1024\"\nj := \"ml-kem-768\"\n", encoding="utf-8")
            Path(folder, "sshd_config").write_text("KexAlgorithms curve25519-sha256\n", encoding="utf-8")
            first, again = (pqc.cbom(pqc.inventory(folder)) for _ in range(2))
        self.assertEqual(first, again)
        self.assertEqual((first["bomFormat"], first["specVersion"]), ("CycloneDX", "1.7"))
        parts = {p["name"]: p for p in first["components"]}
        self.assertEqual(len({p["bom-ref"] for p in first["components"]}), len(first["components"]))
        level = {n: p["cryptoProperties"].get("algorithmProperties", {}).get("nistQuantumSecurityLevel") for n, p in parts.items()}
        self.assertEqual({n: level[n] for n in ("RSA", "X25519", "ML-KEM-768", "ML-KEM-1024")}, {"RSA": 0, "X25519": 0, "ML-KEM-768": 3, "ML-KEM-1024": 5})
        self.assertEqual(parts["RSA"]["evidence"]["occurrences"], [{"location": "a.py", "line": 1}])
        self.assertEqual(parts["key exchange without a post-quantum group"]["cryptoProperties"], {"assetType": "protocol", "protocolProperties": {"type": "ssh"}})


if __name__ == "__main__":
    unittest.main()
