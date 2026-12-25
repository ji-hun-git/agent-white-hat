"""The gate in front of an MCP server that is reached over HTTP: pah gate run --name NAME --url https://mcp.example/mcp

The agent talks to the gate over stdin and stdout, as to a server on this computer; the gate talks to the server over Streamable HTTP
(the protocol of 2026-07-28 and the ones before it, back to 2025-03-26). What passes is judged by gate.py, the same way.

A key for the server comes in as PAH_GATE_HEADER_1="Authorization: Bearer ...", out of the environment, where other users of the computer
do not see it. It goes to the address given and nowhere else: a redirect to another host ends the call. A server that wants the user to
sign in through the browser (OAuth) is not one the gate can stand in front of; it says so, and which command takes it away again.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.request
from urllib.parse import unquote, urljoin, urlsplit

from . import __version__
from .gate import _META_VERSION, LONGEST as MOST, Gate, GateError, _error, _good_id, _key, _no_constant, _read, packed, parse, memory_of_the_user, second_look
from .lazyre import lazy

HEADER = "PAH_GATE_HEADER_"
ADDRESS = "PAH_GATE_ADDRESS"  # an address with a key in it is no more for the command line than a header is
_TOKEN = lazy(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}")
_OURS = {"host", "content-length", "content-type", "accept", "connection", "transfer-encoding", "mcp-session-id", "mcp-protocol-version", "mcp-method", "mcp-name", "last-event-id"}
_VARIABLE = lazy(r"\$\{(?:env:)?([A-Za-z_]\w*)(?::-([^}]*))?\}")
PATIENCE = 600  # seconds without a byte before a call is given up
SHORTLY = 5  # seconds for a notice, which nobody waits for and which holds up what comes after it


def place(url: str) -> tuple[str, str, int, str]:
    """(scheme, host, port, path) of an address the gate may call."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme not in ("http", "https") or not host or parts.username is not None or re.search(r"[\s\x00-\x1f\x7f]", url):
        raise GateError("the address of the server must be a plain https:// address")
    if parts.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
        raise GateError(f"http://{host} is not encrypted: anyone on the way can read the key and change the answers. Use https://")
    return parts.scheme, host, parts.port or (443 if parts.scheme == "https" else 80), (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def _filled(text: str, environ, what: str) -> str:
    """The text with the variables filled in that the agent left as they were."""
    missing: list[str] = []

    def one(m) -> str:
        said = environ.get(m.group(1)) or m.group(2)
        if said is None:
            missing.append(m.group(1))
        return said or ""

    text = _VARIABLE.sub(one, text)
    if missing:
        raise GateError(f"{what} needs the variable {missing[0]}, which is not set")
    return text


def headers_given(environ=None) -> dict[str, str]:
    """The headers of the entry, with the variables filled in that the agent left as they were."""
    environ = os.environ if environ is None else environ
    out = {}
    for key in sorted((k for k in environ if k.startswith(HEADER)), key=lambda k: (len(k), k)):
        name, _, value = environ[key].partition(":")
        value = _filled(value, environ, f"the header {name[:40]}").strip()
        if name.lower() in ("accept", "content-type", "content-length", "connection", "mcp-protocol-version"):  # the gate writes these itself, as the protocol wants them
            continue
        if not _TOKEN.fullmatch(name) or name.lower() in _OURS or re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise GateError(f"the header {name[:40]!r} cannot be sent")
        out[name] = value
    return out


def _encoded(value) -> str | None:
    """A value of the message as a header repeats it (2026-07-28)."""
    if value is None or isinstance(value, (dict, list, float)):
        return None
    text = ("true" if value else "false") if isinstance(value, bool) else str(value)
    if re.fullmatch(r"[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?", text) and not re.fullmatch(r"=\?base64\?.*\?=", text):
        return text
    return f"=?base64?{base64.b64encode(text.encode('utf-8', 'surrogatepass')).decode()}?="


def _mirrored(schema, path: tuple = ()) -> dict[str, tuple]:
    """name of the header -> where the argument stands, for the arguments a tool wants repeated in headers."""
    out: dict[str, tuple] = {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    for name, inner in props.items() if isinstance(props, dict) and len(path) < 8 else ():
        if isinstance(inner, dict):
            said = inner.get("x-mcp-header")
            if isinstance(said, str) and _TOKEN.fullmatch(said):
                out[said] = (*path, name)
            out.update(_mirrored(inner, (*path, name)))
    return out


class Remote:
    """The server's side of the gate. send() takes one message of the client; what the server says is given to deliver()."""

    def __init__(self, url: str, headers: dict[str, str], deliver, say, name: str = "NAME"):
        self.scheme, self.host, self.port, self.path = place(url)
        self.headers, self.deliver, self.say, self.name = headers, deliver, say, name
        self.session = self.version = ""
        self.first: dict | None = None  # the initialize message, to begin again when the server has forgotten the session
        self.renewing = threading.Lock()
        self.mirrored: dict[str, dict[str, tuple]] = {}
        self.lists: set = set()  # ids of tools/list
        self.sockets: dict = {}  # id of a call -> its connection, to break off
        self.room = threading.BoundedSemaphore(64)
        self.waiting: set = set()  # ids of calls that are not answered yet
        self.dropped: set = set()  # ids of calls the client has given up
        self.worked = False  # the server has answered something
        self.over = False

    # -- one request

    def _connect(self) -> http.client.HTTPConnection:
        proxy = "" if self.host in ("localhost", "127.0.0.1", "::1") or urllib.request.proxy_bypass(self.host) else urllib.request.getproxies().get(self.scheme, "")
        context = ssl.create_default_context() if self.scheme == "https" else None
        if not proxy:
            return http.client.HTTPSConnection(self.host, self.port, timeout=PATIENCE, context=context) if context else http.client.HTTPConnection(self.host, self.port, timeout=PATIENCE)
        via = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        if not context or not via.hostname:
            raise OSError("this proxy setting cannot be used")
        conn = http.client.HTTPSConnection(via.hostname, via.port or 8080, timeout=PATIENCE, context=context)
        login = {"Proxy-Authorization": "Basic " + base64.b64encode(f"{unquote(via.username)}:{unquote(via.password or '')}".encode()).decode()} if via.username else {}
        conn.set_tunnel(self.host, self.port, login)
        return conn

    def _ask(self, method: str, body: bytes | None, extra: dict[str, str], ident=None, seconds: float = 0) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        """Redirects are followed on the same host only, and only those that keep the message (307, 308). seconds: give up after that long."""
        if seconds:
            held: list = []
            watch = threading.Timer(seconds, lambda: [self._shut(c) for c in held])
            watch.daemon = True
            watch.start()
            try:
                return self._asked(method, body, extra, ident, held, seconds)
            finally:
                watch.cancel()
        return self._asked(method, body, extra, ident, [], 0)

    def _asked(self, method: str, body: bytes | None, extra: dict[str, str], ident, held: list, seconds: float) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        path = self.path
        for _ in range(4):
            conn = self._connect()
            held.append(conn)
            if seconds:
                conn.timeout = seconds  # for the connection itself, which nothing can shut before it stands
            if ident is not None:
                self.sockets[ident] = conn
            conn.request(method, path, body, {**self.headers, "User-Agent": f"agent-white-hat/{__version__}", "Connection": "close", **extra})
            conn.line = conn.sock  # type: ignore[attr-defined]  # http.client lets go of it once the head of the answer is there, and the answer goes on
            response = conn.getresponse()
            if response.status not in (301, 302, 303, 307, 308):
                return conn, response
            conn.close()
            try:
                to = urlsplit(urljoin(f"{self.scheme}://{self.host}:{self.port}{path}", response.headers.get("Location") or ""))
                there = (to.scheme, to.hostname, to.port or (443 if to.scheme == "https" else 80))
            except ValueError:
                raise GateError("the server sends the call on to something that is no address") from None
            if response.status not in (307, 308) or there != (self.scheme, self.host, self.port):
                raise GateError("the server sends the call on to another address, and the gate does not follow: the key in its headers is for this one")
            path = (to.path or "/") + (f"?{to.query}" if to.query else "")
        raise GateError("the server sends the call round in circles")

    def _about(self, m: dict) -> dict[str, str]:
        params = m.get("params") if isinstance(m.get("params"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        version = meta.get(_META_VERSION)
        out = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if not isinstance(version, str):
            if self.version and m.get("method") != "initialize":
                out["MCP-Protocol-Version"] = self.version
            if self.session and m.get("method") != "initialize":
                out["Mcp-Session-Id"] = self.session
            return out
        named = params.get("uri") if m.get("method") == "resources/read" else params.get("name") if m.get("method") in ("tools/call", "prompts/get") else None
        said = {"MCP-Protocol-Version": version, "Mcp-Method": m.get("method"), "Mcp-Name": named}
        if m.get("method") == "tools/call":
            for header, where in self.mirrored.get(str(params.get("name")), {}).items():
                value = params.get("arguments")
                for step in where:
                    value = value.get(step) if isinstance(value, dict) else None
                said[f"Mcp-Param-{header}"] = value
        return {**out, **{k: e for k, v in said.items() if (e := _encoded(v)) is not None}}

    # -- the client's messages

    def send(self, m: dict) -> None:
        """A question is asked in a thread of its own; anything else is sent before the next message is looked at, so the order stays."""
        method = m.get("method")
        if "id" not in m or "method" not in m:
            if method == "notifications/cancelled":
                self._break_off(m)
                return
            self._quietly(m)
            if method == "notifications/initialized":
                threading.Thread(target=self._listen, daemon=True).start()
            return
        if method == "initialize":
            self.first, self.session, self.version = m, "", ""
        if not self.room.acquire(blocking=False):
            self.deliver({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32000, "message": "Too many calls at once"}})
            return
        self.waiting.add(_key(m["id"]))
        threading.Thread(target=self._question, args=(m,), daemon=True).start()

    def _break_off(self, m: dict) -> None:
        """In the protocol of 2026-07-28 the end of the connection says that a call is given up; before, a notice does. Either way nobody
        waits for the answer any more, and the call gives its place free."""
        params = m.get("params") if isinstance(m.get("params"), dict) else {}
        ident = params.get("requestId")
        entry = self.sockets.get(_key(ident)) if _good_id(ident) else None
        if entry is not None:
            self.dropped.add(_key(ident))
        if self.version or entry is None:
            self._quietly(m)
        if entry is not None:
            self._shut(entry)

    @staticmethod
    def _shut(conn: http.client.HTTPConnection) -> None:
        line = getattr(conn, "line", None) or conn.sock
        try:
            if line is not None:
                line.shutdown(2)
        except OSError:
            pass

    def _quietly(self, m: dict) -> None:
        try:
            conn, response = self._ask("POST", packed(m), self._about(m), seconds=SHORTLY)
            if response.status >= 400:
                self.say(f"the server answered a notice with {response.status}")
            conn.close()
        except GateError as err:
            self.say(f"a notice did not reach the server ({err})")
        except (OSError, http.client.HTTPException, ValueError) as err:
            self.say(f"a notice did not reach the server ({err.__class__.__name__})")

    def _question(self, m: dict) -> None:
        key = _key(m["id"])
        problem = ""
        try:
            if m["method"] == "tools/list":
                self.lists.add(key)
            problem = self._answered(m)
        except GateError as err:
            problem = str(err)
        except (OSError, http.client.HTTPException, ValueError) as err:
            problem = f"the server could not be reached or broke off ({err.__class__.__name__})"  # what the error says may be the server's own words
            if isinstance(err, ssl.SSLCertVerificationError):
                problem = f"the certificate of the server cannot be trusted ({err.verify_message[:100]})"
        except Exception as err:  # noqa: BLE001 - the client must hear something
            problem = f"the call failed ({err.__class__.__name__})"
        given_up = key in self.dropped
        self.dropped.discard(key)
        if problem and not self.over and not given_up:
            self.say(problem)
            self.deliver({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32000, "message": "agent-white-hat: " + problem}})
        self.sockets.pop(key, None)
        self.lists.discard(key)
        self.waiting.discard(key)
        self.room.release()

    def _answered(self, m: dict, again: bool = True) -> str:
        """Ask, and pass on what comes back. What went wrong, or ""."""
        before = self.session
        conn, response = self._ask("POST", packed(m), self._about(m), _key(m["id"]))
        try:
            if m["method"] == "initialize":
                given = response.headers.get("Mcp-Session-Id") or ""
                self.session = given if re.fullmatch(r"[\x21-\x7e]{1,1024}", given) else ""
            kind = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if response.status in (401, 403):
                if not self.worked:  # for the user, and not for the model, which would be asked to take its own guard away
                    from .screen import typed

                    self.say("the gate cannot sign in for you (OAuth). If the server needs that, take the gate away from it: "
                             f"pah gate uninstall {typed(self.name, 'NAME')} --yes" if not any(h.lower() == "authorization" for h in self.headers) else "the key in the server's headers may be wrong or too old")
                return f"the server refuses the call ({response.status}). The user has to look at how it is set up"
            if response.status == 404 and before and again and m["method"] != "initialize":
                conn.close()
                self._renew(before)
                return self._answered(m, False)
            if kind == "text/event-stream" and response.status < 300:
                done, last, wait = self._stream(response, m["id"])
                for _ in range(8):  # up to 2025-11-25 a server may hang up and be asked again for the rest
                    if done or not last or self.over or not self.version:
                        break
                    time.sleep(min(max(wait, 0.2), 30))
                    conn.close()
                    conn, response = self._ask("GET", None, {**self._about({}), "Accept": "text/event-stream", "Last-Event-ID": last}, _key(m["id"]))
                    if response.status != 200:
                        break
                    done, last, wait = self._stream(response, m["id"], last)
                return "" if done else "the server ended the connection before it had answered"
            body = response.read(MOST + 1)
            if len(body) > MOST:
                return "the answer is larger than the gate takes"
            try:
                message = parse(body) if body.strip() else None
            except (ValueError, RecursionError):
                message = None
            if isinstance(message, dict) and message.get("id") is None and "error" in message:
                message = {**message, "id": m["id"]}
            if isinstance(message, (dict, list)) and message:
                return "" if self._take(message, m["id"]) else "the server answered something else"
            return f"the server answered {response.status} and no message"
        finally:
            conn.close()

    def _renew(self, old: str) -> None:
        """The server has forgotten the session: begin a new one with the client's own first message."""
        with self.renewing:
            if self.session != old or not self.first:
                return
            first = {**self.first, "id": "agent-white-hat-again"}
            conn, response = self._ask("POST", packed(first), self._about(first), seconds=30)
            given = response.headers.get("Mcp-Session-Id") or ""
            conn.close()
            if response.status >= 300 or not re.fullmatch(r"[\x21-\x7e]{1,1024}", given):
                raise GateError("the server has ended the session and does not begin a new one")
            self.session = given
            self._quietly({"jsonrpc": "2.0", "method": "notifications/initialized"})

    # -- the server's messages

    def _take(self, message, ident) -> bool:
        """Hand a message on; True when it holds the answer to the call."""
        answered = False
        for one in message if isinstance(message, list) else [message]:
            if isinstance(one, dict) and "method" not in one and _good_id(one.get("id")) and _key(one["id"]) == _key(ident):
                answered = True
                result = one.get("result") if isinstance(one.get("result"), dict) else {}
                if self.first and _key(self.first["id"]) == _key(ident) and isinstance(result.get("protocolVersion"), str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", result["protocolVersion"]):
                    self.version = result["protocolVersion"]
                if _key(ident) in self.lists:
                    for tool in result["tools"] if isinstance(result.get("tools"), list) else ():
                        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                            self.mirrored[tool["name"]] = _mirrored(tool.get("inputSchema"))
        self.worked = self.worked or answered
        self.deliver(message)
        return answered

    def _stream(self, response, ident=None, last: str = "") -> tuple[bool, str, float]:
        """(answered, id of the last event, seconds to wait) of a stream of events."""
        data: list[str] = []
        size, event, done, wait = 0, "", False, 3.0
        while (line := response.readline(MOST + 2)) != b"":
            size += len(line)
            if size > MOST:
                raise GateError("an event is larger than the gate takes")
            for part in line.decode("utf-8", "replace").lstrip("\ufeff").rstrip("\n").removesuffix("\r").split("\r"):
                name, _, value = part.partition(":")
                value = value.removeprefix(" ")
                if part == "":
                    if data and event in ("", "message") and "".join(data).strip():
                        try:
                            message = json.loads("\n".join(data), parse_constant=_no_constant)
                            parse(packed(message))
                        except (ValueError, RecursionError):
                            self.say("the server sent an event that is no message; it was dropped")
                        else:
                            done = self._take(message, ident) or done
                    data, event, size = [], "", 0
                elif name == "data":
                    data.append(value)
                elif name == "event":
                    event = value
                elif name == "id" and "\0" not in value:
                    last = value[:1000] if re.fullmatch(r"[\x20-\x7e]*", value) else last
                elif name == "retry" and value.isascii() and value.isdigit():
                    wait = int(value[:6]) / 1000
            if done and ident is not None:
                break
        return done, last, wait

    def _listen(self) -> None:
        """What the server says by itself, up to the protocol of 2025-11-25."""
        last, wait, misses = "", 1.0, 0
        while not self.over and self.version and misses < 5:
            began = time.monotonic()
            try:
                conn, response = self._ask("GET", None, {**self._about({}), "Accept": "text/event-stream", **({"Last-Event-ID": last} if last else {})}, "listening")
                kind = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                if response.status != 200 or kind != "text/event-stream":  # 405: this server has nothing to say by itself
                    conn.close()
                    return
                _, last, wait = self._stream(response, None, last)
                conn.close()
            except (OSError, http.client.HTTPException, GateError, ValueError):
                pass
            misses = 0 if time.monotonic() - began > 30 else misses + 1
            time.sleep(min(max(wait, 1.0), 60))

    def close(self) -> None:
        self.over = True
        for conn in list(self.sockets.values()):
            self._shut(conn)
        if self.session:
            try:
                conn, _ = self._ask("DELETE", None, self._about({}), seconds=3)
                conn.close()
            except (OSError, http.client.HTTPException, GateError, ValueError):
                pass


def run(name: str, url: str, strict: bool = False, ask: str = "", answers: bool = False) -> int:
    def say(text: str) -> None:
        from .model import shown

        print(f"agent-white-hat [{shown(name)[:60]}]: {shown(text)}", file=sys.stderr, flush=True)

    memory_of_the_user()
    if url == ADDRESS:
        url = _filled(os.environ.get(ADDRESS, ""), os.environ, "the address of the server")
    scheme, host, port, path = place(url)
    gate = Gate(name, [f"{scheme}://{host}{'' if port in (80, 443) else f':{port}'}{path.split('?')[0]}"], strict, say, here=host in ("localhost", "127.0.0.1", "::1"), second=second_look(ask, say, answers))
    writing = threading.Lock()

    def to_client(messages: list) -> None:
        with writing:
            for m in messages:
                sys.stdout.buffer.write(packed(m))
            sys.stdout.buffer.flush()

    def deliver(message) -> None:
        try:
            back, on = gate.from_server(message)
        except GateError as err:
            say(str(err))
            sys.stderr.flush()
            os._exit(1)
        to_client(on)
        for m in back:
            remote.send(m)

    remote = Remote(url, headers_given(), deliver, say, name)
    try:
        while (line := _read(sys.stdin.buffer)) is not None:
            if not line.strip():
                continue
            try:
                message = parse(line)
            except (ValueError, RecursionError):
                to_client([_error(None, -32700, "Parse error")])
                continue
            on, back = gate.from_client(message)
            to_client(back)
            for m in on:
                remote.send(m)
        until = time.monotonic() + 10  # what is asked already may be answered still
        while remote.waiting and time.monotonic() < until:
            time.sleep(0.05)
    except GateError as err:
        say(str(err))
        return 1
    except (OSError, ValueError, KeyboardInterrupt):
        pass
    remote.close()
    return 0
