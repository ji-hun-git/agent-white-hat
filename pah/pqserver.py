"""`pah pqc --server`: does a server agree on its keys in a way that a recording made today will not give away later?

No cryptography is needed to find out. In TLS 1.3 a client may name the groups it knows and send no key at all; the server answers with a
HelloRetryRequest that names the group it wants (RFC 9846, 4.2.4 and 4.3.8; the same in RFC 8446), and the connection is closed there. An SSH server lists its key
exchanges in its first packet (RFC 4253, 7.1). Nothing is logged in to, and nothing but the name of the server is sent.

One connection asks which group the server prefers. If that is a classical one, a second offers only post-quantum groups, to tell a server that
could from one that cannot. This speaks for the server alone: a browser, agent or SSH client has to offer the same group."""
from __future__ import annotations

import os
import re
import socket
import struct
import time
import urllib.parse

from .pqc import PQ_NAME

# IANA, TLS Supported Groups
HYBRID = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
PURE = {0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024"}
CLASSICAL = {0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001E: "X448"}
NAMES = {**HYBRID, **PURE, **CLASSICAL}
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")  # the "random" of a HelloRetryRequest
CIPHERS = (0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035)
SIGNATURES = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0201)
MAX_BYTES = 70_000
VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


class NoAnswer(Exception):
    pass


def where(target: str) -> tuple[str, str, int]:
    """("tls" or "ssh", host, port) of what the user typed: a name, name:port, an address in brackets, or a URL."""
    text = target.strip()
    if not re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", text):
        text = "//" + text
    try:
        url = urllib.parse.urlsplit(text)
        host, port = url.hostname or "", url.port
    except ValueError as err:
        raise NoAnswer(f"not an address: {target}") from err
    kind = "ssh" if url.scheme in ("ssh", "sftp", "git+ssh") or (not url.scheme and port == 22) else "tls"
    if not host or url.scheme in ("http", "ws", "file", "ftp") or re.search(r"[\s\x00-\x20\x7f]", host):
        raise NoAnswer(f"{url.scheme}:// is not encrypted: there is no key exchange to look at" if url.scheme in ("http", "ws", "ftp") else f"not an address: {target}")
    try:
        name = host if ":" in host else host.encode("idna").decode()
    except UnicodeError as err:
        raise NoAnswer(f"not an address: {target}") from err
    return kind, name, port or (22 if kind == "ssh" else 443)


def _is_address(host: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except (OSError, ValueError):
            pass
    return False


def client_hello(host: str, groups: list[int]) -> bytes:
    def block(data: bytes, size: int = 2) -> bytes:
        return len(data).to_bytes(size, "big") + data

    def words(values) -> bytes:
        return b"".join(struct.pack(">H", v) for v in values)

    extensions = [(10, block(words(groups))), (11, b"\x01\x00"), (13, block(words(SIGNATURES))), (16, block(block(b"http/1.1", 1))), (23, b""),
                  (43, block(words((0x0304, 0x0303)), 1)), (45, b"\x01\x01"), (51, block(b"")), (0xFF01, b"\x00")]
    if not _is_address(host):  # RFC 6066: no literal addresses here
        extensions.insert(0, (0, block(b"\x00" + block(host.encode("ascii")))))
    body = (b"\x03\x03" + os.urandom(32) + block(os.urandom(32), 1) + block(words(CIPHERS)) + b"\x01\x00"
            + block(b"".join(struct.pack(">H", number) + block(data) for number, data in extensions)))
    return b"\x16\x03\x01" + block(b"\x01" + block(body, 3))


class _Line:
    """A connection with one deadline for all of it, so that a server which answers a byte at a time cannot hold the check."""

    def __init__(self, host: str, port: int, seconds: float):
        self.until, self.got, self.seen = time.monotonic() + seconds, b"", 0
        try:
            self.sock = socket.create_connection((host, port), timeout=seconds)
        except (OSError, UnicodeError) as err:
            raise NoAnswer(f"no connection: {err}") from err

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, data: bytes) -> None:
        try:
            self.sock.sendall(data)
        except OSError as err:
            raise NoAnswer(f"the connection was closed: {err}") from err

    def read(self, n: int) -> bytes:
        while len(self.got) < n:
            left = self.until - time.monotonic()
            if left <= 0 or self.seen > MAX_BYTES:
                raise NoAnswer("no complete answer in time" if left <= 0 else "the answer is far too long")
            self.sock.settimeout(left)
            try:
                data = self.sock.recv(16_384)
            except OSError as err:
                raise NoAnswer(f"no complete answer: {err}") from err
            if not data:
                raise NoAnswer("the server closed the connection without an answer")
            self.got += data
            self.seen += len(data)
        out, self.got = self.got[:n], self.got[n:]
        return out


def _server_hello(body: bytes) -> tuple[int, int | None]:
    """(protocol version, selected group) of a ServerHello or HelloRetryRequest."""
    if len(body) < 38:
        raise NoAnswer("the server's answer is not TLS")
    version, retry = struct.unpack(">H", body[:2])[0], body[2:34] == RETRY
    at = 35 + body[34] + 3
    group = None
    if len(body) >= at + 2:
        end = min(len(body), at + 2 + struct.unpack(">H", body[at:at + 2])[0])
        at += 2
        while at + 4 <= end:
            number, size = struct.unpack(">HH", body[at:at + 4])
            data = body[at + 4:at + 4 + size]
            at += 4 + size
            if number == 43 and len(data) == 2:
                version = struct.unpack(">H", data)[0]
            elif number == 51 and len(data) >= 2 and (len(data) == 2) == retry:
                group = struct.unpack(">H", data[:2])[0]
    return version, group


def ask_tls(host: str, port: int, groups: list[int], seconds: float) -> tuple[int, int | None] | None:
    """What the server chooses among these groups; None when it refuses them all."""
    with _Line(host, port, seconds) as line:
        line.send(client_hello(host, groups))
        message = b""
        while True:
            kind, _, size = struct.unpack(">BHH", line.read(5))
            if kind not in (20, 21, 22) or size > 16_640:
                raise NoAnswer("the server's answer is not TLS")
            data = line.read(size)
            if kind == 21:
                return None
            if kind == 22:
                message += data
                if message[:1] != b"\x02":
                    raise NoAnswer("the server's answer is not TLS")
                if len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], "big"):
                    return _server_hello(message[4:4 + int.from_bytes(message[1:4], "big")])


def ask_ssh(host: str, port: int, seconds: float) -> dict:
    """The lists of an SSH server's first packet, which is sent in the clear: key exchanges and host key types."""
    with _Line(host, port, seconds) as line:
        line.send(b"SSH-2.0-pah\r\n")
        banner = b""
        for _ in range(50):  # RFC 4253, 4.2: other lines may come first
            banner = b""
            while not banner.endswith(b"\n"):
                banner += line.read(1)
                if len(banner) > 1000:
                    raise NoAnswer("the server's answer is not SSH")
            if banner.startswith(b"SSH-"):
                break
        else:
            raise NoAnswer("the server's answer is not SSH")
        size, padding = struct.unpack(">IB", line.read(5))
        if not 18 < size <= 35_000:
            raise NoAnswer("the server's answer is not SSH")
        packet = line.read(size - 1)[:max(0, size - 1 - padding)]
        if packet[:1] != b"\x14":
            raise NoAnswer("the server did not list its key exchanges")
        lists, at = [], 17
        for _ in range(2):
            n = int.from_bytes(packet[at:at + 4], "big")
            lists.append([w for w in packet[at + 4:at + 4 + n].decode("ascii", "replace").split(",") if w])
            at += 4 + n
        return {"software": banner.decode("ascii", "replace").strip()[:100], "exchanges": lists[0], "host_keys": lists[1]}


def check(target: str, seconds: float = 10.0) -> dict:
    """What a server does: "preferred" (it picks a post-quantum exchange), "offered" (it can, when the client insists or asks first), "missing", or "unknown"."""
    out = {"target": target, "state": "unknown", "exchange": None, "version": None}
    try:
        kind, host, port = where(target)
        out |= {"protocol": kind, "host": host, "port": port}
        if kind == "ssh":
            seen = ask_ssh(host, port, seconds)
            ready = [k for k in seen["exchanges"] if PQ_NAME.search(k)]
            real = [k for k in seen["exchanges"] if not re.match(r"ext-info-|kex-strict-", k)]
            # The client's order decides in SSH, so a server can only offer it: "preferred" when it also stands first in the server's own list.
            return out | {"version": seen["software"], "exchange": (ready or real or [None])[0],
                          "state": ("preferred" if real and real[0] in ready else "offered") if ready else "missing",
                          "host_keys": seen["host_keys"]}
        quantum = [*HYBRID, *PURE]
        first = ask_tls(host, port, [*quantum, *CLASSICAL], seconds)
        if first is None:
            return out | {"why": "the server refused the handshake"}
        version, group = first
        out |= {"version": VERSIONS.get(version, f"0x{version:04x}"), "exchange": NAMES.get(group) if group is not None else None}
        if version < 0x0304:
            return out | {"state": "missing"}
        if group is None:
            return out | {"why": "the server did not say which group it wants"}
        if group in HYBRID or group in PURE:
            return out | {"state": "preferred"}
        again = ask_tls(host, port, quantum, seconds)
        able = again is not None and again[0] == 0x0304 and (again[1] in HYBRID or again[1] in PURE)
        return out | {"state": "offered" if able else "missing", **({"offers": NAMES[again[1]]} if able else {})}
    except NoAnswer as err:
        return out | {"state": "unknown", "why": str(err)[:200]}


TEXT = {
    "en": {"preferred": "post-quantum: it chooses {exchange}", "offered": "partly: it can use {offers}, but chooses {exchange} when both are offered",
           "preferred_ssh": "post-quantum: it offers {exchange} first",
           "offered_ssh": "partly: it offers {exchange}, but not first", "missing": "not post-quantum: {exchange} ({version}). What is recorded today can be read once such a machine exists",
           "missing_old": "not post-quantum: {version} has no post-quantum key exchange", "unknown": "not known: {why}",
           "tail": "This is the server's side. Your own client must offer the same exchange: current browsers do, OpenSSH since 9.0, Go since 1.24, OpenSSL since 3.5."},
    "ko": {"preferred": "양자내성: {exchange} 방식을 고릅니다", "offered": "일부만: {offers} 방식도 할 수 있지만, 둘 다 제안하면 {exchange} 방식을 고릅니다",
           "preferred_ssh": "양자내성: {exchange} 방식을 먼저 제안합니다",
           "offered_ssh": "일부만: {exchange} 방식을 제안하지만 첫 순서가 아닙니다", "missing": "양자내성 아님: {exchange} ({version}). 오늘 녹음한 통신을 나중에 양자컴퓨터로 풀 수 있습니다",
           "missing_old": "양자내성 아님: {version}에는 양자내성 키 교환이 없습니다", "unknown": "알 수 없음: {why}",
           "tail": "서버 쪽 결과입니다. 내 프로그램도 같은 방식을 제안해야 합니다. 요즘 브라우저, OpenSSH 9.0 이상, Go 1.24 이상, OpenSSL 3.5 이상은 제안합니다."},
}


def render(rows: list[dict], lang: str = "en", look=None) -> str:
    from .lang import of_message
    from .model import shown
    from .screen import Look

    look, t, lines = look or Look(), TEXT.get(lang, TEXT["en"]), []
    for row in rows:
        key = row["state"]
        if key in ("preferred", "offered") and row.get("protocol") == "ssh":
            key += "_ssh"
        elif key == "missing" and not row["exchange"]:
            key = "missing_old"
        name = f"{row['protocol']}://{row['host']}:{row['port']}" if row.get("host") else row["target"]
        lines += look.flow([("strong", shown(name)), ("", shown(t[key].format(exchange=row["exchange"], offers=row.get("offers"), version=row["version"], why=of_message(row.get("why", ""), lang))))], "", "    ")
    return "\n".join([*lines, "", *look.flow(t["tail"])])
