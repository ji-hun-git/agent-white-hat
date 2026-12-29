"""The web guard: shared answers with the Node.js engine, the WSGI and ASGI middleware, and what must never be refused."""
import asyncio
import base64
import gzip
import io
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this

from pah import webguard as web  # noqa: E402

VECTORS = json.loads((ROOT / "tests" / "webguard_vectors.json").read_text(encoding="utf-8"))


def guard(**options):
    return web.Guard(**{"on_event": lambda e: None, **options})


def request(r: dict) -> web.Request:
    path, _, query = r["url"].partition("?")
    body = base64.b64decode(r["body64"]) if "body64" in r else (r.get("body") or "").encode()
    return web.Request(r.get("method", "GET"), path, query, r.get("headers") or {}, r.get("peer", ""), body, r.get("cut", False))


def wsgi_call(app, method="GET", path="/", query="", headers=None, body=b"", peer="8.8.8.8", **extra):
    got = {}

    def start(status, response_headers, exc_info=None):
        got.update(status=int(status[:3]), headers=dict(response_headers))

    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, "REMOTE_ADDR": peer, "CONTENT_LENGTH": str(len(body)) if body else "",
               "wsgi.input": io.BytesIO(body), **{"HTTP_" + k.upper().replace("-", "_"): v for k, v in (headers or {}).items()}, **extra}
    if "CONTENT_TYPE" not in environ and headers and "content-type" in headers:
        environ["CONTENT_TYPE"] = headers["content-type"]
    result = app(environ, start)
    try:
        got["body"] = b"".join(result)
    finally:
        if hasattr(result, "close"):
            result.close()
    return got


def asgi_call(app, method="GET", path="/", query=b"", headers=(), chunks=(b"",), peer="8.8.8.8", kind="http"):
    sent, parts = [], [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]
    scope = {"type": kind, "method": method, "path": path, "raw_path": path.encode(), "query_string": query, "headers": list(headers), "client": (peer, 1)}

    async def receive():
        return parts.pop(0) if parts else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent


async def echo_app(scope, receive, send):
    size = 0
    while True:
        message = await receive()
        size += len(message.get("body", b""))
        if not message.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"%d" % size})


class Shared(unittest.TestCase):
    def test_requests(self):
        g = guard()
        for r in VECTORS["requests"]:
            with self.subTest(url=r["url"][:80], want=r["want"]):
                self.assertEqual(g.judge(request(r)), r["want"])

    def test_scenarios(self):
        for s in VECTORS["scenarios"]:
            now = [0.0]
            g = guard(**s["options"], clock=lambda now=now: 1000 + now[0])
            for n, step in enumerate(s["steps"]):
                now[0] = step["at"]
                for i in range(step.get("repeat", 1)):
                    req = request(step)
                    decision = g.before(req)
                    self.assertEqual(decision.status if decision else None, step["want"], f"{s['name']}, step {n}, time {i}")
                    if not decision and step["status"]:
                        g.after(req, step["status"], step.get("answer"))

    @unittest.skipUnless(shutil.which("node"), "Node.js is not installed")
    def test_the_node_engine_gives_the_same_answers(self):
        done = subprocess.run(["node", str(ROOT / "tests" / "webguard_node.mjs")], capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_both_engines_read_the_same_rules(self):
        self.assertEqual((ROOT / "pah" / "data" / "webguard.json").read_bytes(), (ROOT / "web" / "webguard.json").read_bytes())


class Rules(unittest.TestCase):
    def test_a_word_that_a_rule_needs_is_really_needed(self):
        """No rule matches a text of the vectors that has none of its words, and the list of rules by the signs in a text misses none."""
        for r in VECTORS["requests"]:
            req = request(r)
            for _, value in [*web._pairs(req.query), *web.body_values(req.body, req.headers.get("content-type", ""))]:
                for text in (web.normalize(value), web._uncommented(web._decoded(value))):
                    hits = [(name, find, needs) for name, find, needs in web._ATTACKS[0] if find(text)]
                    for name, find, needs in hits:
                        self.assertTrue(not needs or any(word in text for word in needs), (name, find.__self__.pattern, text))
                    self.assertEqual([h for h in hits if h not in web._likely(web._ATTACKS, text)], [], text)

    def test_every_pattern_takes_linear_time(self):
        units = ["a", " ", "'", '"', "<", "<a ", "on", "onx=", "..", "../", "/", "(", "(select ", "select a from ", "or ", "' or ", "${", "{{", "%", "$(", ";", ";cat ", "&", "=", "1=1 ", "x\n", "\\", "<!doctype a ", "0x2f",
                 "http://a:", "union ", "etc/", "//etc/", ". ", "/*", "*/", "case when ", "if(a,", "cast(a ", "etc", "{{ ", "<meta ", "on ", "file:", "select(*blimit=", "|", "{%", "%25",
                 "[", "/[a", "/etc/[a]", "$a", "${a", "$a[b]", "for ", "for /f %", "if ", "if a ", "if a==", "if exist ", "alias a", ";a -", "sudo -a ", "('a", "\"a\".", "::", "{,a", "while(", "()", ">/", "../a/", "a.", "java.io.", "create function a(", ";insert a (", "curl a", "|rev "]
        others = [("other", rx.search, ()) for rx in (web._SECRET_FILE, web._PRODUCT_PAGE, web._LOGIN, web._ATTACK_WORD, web._PLAIN_WORD, web._PLAIN_NAME, web._SECRET_FIELD, web._SEARCH_FIELD, web._UPLOAD_PROGRAM, web._XML, web._UPLOAD_NAME, web._ACCOUNT, web._STRING, web._PART_NAME)]
        for name, find, _ in [*web._ATTACKS[0], *others]:
            for unit in units:
                text = (unit * web.MAX_VALUE)[:web.MAX_VALUE]
                text = text.encode() if isinstance(find.__self__.pattern, bytes) else text
                self.assertLess(self.quickest(lambda f=find, t=text: f(t)), 0.1, (name, unit, find.__self__.pattern[:80]))
        for pair in random.Random(3).sample(list(itertools.product(units, units)), 200):
            text = ("".join(pair) * web.MAX_VALUE)[:web.MAX_VALUE]
            self.assertLess(self.quickest(lambda t=text: web.attack_in(t)), 0.15, pair)

    @staticmethod
    def quickest(run) -> float:
        best = 9.0
        for _ in range(4):
            started = time.perf_counter()
            run()
            best = min(best, time.perf_counter() - started)
            if best < 0.05:
                break
        return best

    def test_a_hostile_body_is_judged_quickly(self):
        g = guard()
        for body in (b"a=" + b"%25" * 42000, b"&".join(b"a=(select ' or <" for _ in range(8000)), b"[" * 120000, json.dumps(["' or <a (select " * 40] * 200).encode(), json.dumps(["//etc/" * 1365] * 15).encode(),
                     json.dumps([f"{i} ' or" for i in range(9000)]).encode(), b'"' * 120000, b"\\" * 120000):
            kind = "application/json" if body[:1] in b'["\\' else "application/x-www-form-urlencoded"
            self.assertLess(self.quickest(lambda b=body, k=kind: g.judge(web.Request("POST", "/", "", {"content-type": k}, "", b))), 1.0, body[:40])

    LONG_RUNS = ("\n", "\r\n", " ", ".", ". ", "\t", "/", "../", "a b ../c ", "<!entity ", "<iframe ", '"', "\\", "{%", "'", ";", "&", "content-disposition: ", "filename=", "[", "*", "--", "%2", "\0", "etc/ a ", "=\"", "='", "<a>", "<![CDATA[", "$a[", "if a ", "/[a]")

    def test_long_runs_of_one_thing_are_judged_quickly(self):
        """Each kind of body, filled with 130,000 characters of what a rule or a reader looks for."""
        g = guard()
        for unit in self.LONG_RUNS:
            text = (unit * (130_000 // len(unit) + 1))[:130_000]
            for kind, body in (("application/x-www-form-urlencoded", f"a={text}x"), ("application/json", json.dumps({"a": text + "x"})), ("application/json", '{"a":"' + text + "x"),
                               ("text/plain", text + "x"), ("text/xml", f"<{text}x"), ("", f"<{text}x"), ("multipart/form-data; boundary=b", f'--b\r\nContent-Disposition: form-data; name="a"{text}\r\n\r\n{text}\r\n--b--')):
                request = web.Request("POST", "/x", "", {"content-type": kind}, "", body.encode())
                self.assertLess(self.quickest(lambda r=request: g.judge(r)), 0.6, f"{kind or 'no type'}: {unit!r}")

    def test_keys_in_text(self):
        def of(n):
            return ("aB3" * 100)[:n]

        for name, text in [("Anthropic key", "sk-ant-api03-" + of(40)), ("AWS key", "AK" + "IA" + "A1B2" * 4), ("GitHub token", "gh" + "p_" + of(36)), ("database password", f"postgres://app:{of(12)}@db.internal/app"),
                           ("private key", "-----BEGIN PRIVATE" + " KEY-----\n" + of(64))]:
            self.assertEqual([f[0] for f in web.leaks(f'x "{text}" y'.encode())], [name])
        self.assertEqual(web.leaks(b"see sk-learn, https://user:pw@x and postgres://localhost/app"), [])


class State(unittest.TestCase):
    def test_workers_share_blocks(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            store = Path(folder) / "blocks.db"
            one, two = guard(store=store), guard(store=store)
            self.assertIsNone(two.before(web.Request("GET", "/", peer="8.8.8.8")))
            one.before(web.Request("GET", "/.env", peer="8.8.8.8"))
            two.store._cache.clear()
            self.assertEqual(two.before(web.Request("GET", "/", peer="8.8.8.8")).rule, "address")
            two.unblock("8.8.8.8")
            one.store._cache.clear()
            one._seen.clear()
            self.assertIsNone(one.before(web.Request("GET", "/", peer="8.8.8.8")))
            for g in (one, two):
                g.store._db().close()

    def test_made_up_keys(self):
        g = guard(canary="a secret")
        probe = g.before(web.Request("GET", "/.env", peer="8.8.8.8"))
        self.assertEqual(probe.status, 200)
        token = re.search(rb"=(\w{3}_\w{3,4}_[0-9a-f]{32})\n", probe.decoy).group(1).decode()
        thief = web.Request("GET", "/api", headers={"authorization": f"Bearer {token}"}, peer="9.9.9.9")
        self.assertEqual(g.before(thief).rule, "canary")
        self.assertEqual(g.before(web.Request("GET", "/", peer="9.9.9.9")).rule, "address")
        self.assertIsNone(g.before(web.Request("GET", "/", f"k={token[:-32]}{'0' * 32}", peer="9.9.9.8")))
        # wherever it stands it is noticed, but only a header that no page can set tells who is asking
        for n, kwargs in enumerate(({"query": f"x={token}"}, {"body": f'{{"key": "{token}"}}'.encode()}, {"headers": {"x-auth-token": token}}, {"headers": {"cookie": f"k={token}"}})):
            self.assertEqual(g.before(web.Request("GET", "/", peer=f"9.9.8.{n}", **kwargs)).rule, "canary")
            self.assertIsNone(g.before(web.Request("GET", "/", peer=f"9.9.8.{n}")))
        self.assertNotEqual(probe.decoy, guard(canary="another").before(web.Request("GET", "/.env", peer="8.8.8.8")).decoy)

    def test_events_carry_no_query_and_no_key(self):
        events = []
        g = guard(on_event=events.append)
        g.before(web.Request("GET", "/s", "q=<script>&email=kim@example.com", peer="8.8.8.8"))
        g.response(web.Request("GET", "/"), b"sk_" + b"live_" + b"a1B2" * 8)
        self.assertEqual([e["event"] for e in events], ["refused", "leak"])
        self.assertNotIn("example.com", json.dumps(events))
        self.assertNotIn("a1B2a1B2", json.dumps(events))

    def test_many_addresses_do_not_fill_the_memory(self):
        g = guard()
        g.MAX_ADDRESSES = 500
        for i in range(2000):
            g.before(web.Request("GET", "/s", "q=<script>", peer=f"45.{i >> 8}.{i & 255}.9"))
        self.assertLessEqual(len(g._seen), 500)
        self.assertLessEqual(len(g._known), 502)

    def test_threads(self):
        g, errors = guard(), []

        def work(n):
            try:
                for i in range(200):
                    req = web.Request("POST", "/login" if i % 2 else f"/p{i}", "q=<b" if i % 3 else "", {}, f"45.1.{n}.{i % 5}")
                    if not g.before(req):
                        g.after(req, 401 if i % 2 else 404)
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])


class Middleware(unittest.TestCase):
    def test_wsgi_body_and_answer(self):
        def app(environ, start_response):
            body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"%d" % len(body)]

        mw = web.WSGI(app, on_event=lambda e: None)
        for size in (0, 10, web.MAX_BODY, web.MAX_BODY + 1, 300_000):
            self.assertEqual(wsgi_call(mw, "POST", body=b"x" * size)["body"], b"%d" % size)
        form = {"content-type": "application/x-www-form-urlencoded"}
        self.assertEqual(wsgi_call(mw, "POST", headers=form, body=b"a=%3Cscript%3E")["status"], 403)
        self.assertEqual(wsgi_call(mw, path="/.env")["status"], 404)
        self.assertEqual(wsgi_call(mw)["status"], 403)

    def test_wsgi_large_body_read_by_line(self):
        lines = [b"line %d\n" % i for i in range(20_000)]
        body = b"".join(lines)
        self.assertGreater(len(body), web.MAX_BODY)
        got = []

        def app(environ, start_response):
            got.extend(environ["wsgi.input"])
            start_response("204 No Content", [])
            return []

        wsgi_call(web.WSGI(app, on_event=lambda e: None), "POST", body=body)
        self.assertEqual(got, lines)

    def test_wsgi_closes_the_app_and_masks_keys(self):
        key, closed = b"sk_" + b"live_" + b"a1B2" * 8, []

        class Body:
            def __iter__(self):
                return iter([b"{", key, b"}"])

            def close(self):
                closed.append(True)

        def app(environ, start_response):
            start_response("200 OK", [("Content-Type", "application/json")])
            return Body()

        body = wsgi_call(web.WSGI(app, on_event=lambda e: None, leak_mode="mask"))["body"]
        self.assertEqual(len(body), len(key) + 2)
        self.assertNotIn(key, body)
        self.assertEqual(closed, [True])

    def test_asgi_body_and_answer(self):
        mw = web.ASGI(echo_app, on_event=lambda e: None)
        chunked = [(b"transfer-encoding", b"chunked"), (b"content-type", b"application/json")]
        for chunks in ([b"{}"], [b"x" * 1000] * 5, [b"x" * 60_000] * 5):
            self.assertEqual(asgi_call(mw, "POST", headers=chunked, chunks=chunks)[-1]["body"], b"%d" % sum(map(len, chunks)))
        self.assertEqual(asgi_call(mw, "POST", headers=chunked, chunks=[b'{"a":"<scr', b'ipt>"}'])[0]["status"], 403)
        self.assertEqual(asgi_call(mw, path="/.git/HEAD")[0]["status"], 404)
        self.assertEqual(asgi_call(mw)[0]["status"], 403)
        self.assertEqual(asgi_call(mw, kind="websocket")[0], {"type": "websocket.close", "code": 1008})

    def test_wsgi_details(self):
        """What servers and apps may rely on under PEP 3333, each once broken by the guard."""
        class File:
            def __init__(self, stream):
                self.stream = stream

            def __iter__(self):
                return iter([self.stream.read()])

        def files(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return environ["wsgi.file_wrapper"](io.BytesIO(b"a file"))

        def short(environ, start_response):  # reads by line, and with None as the size
            stream = environ["wsgi.input"]
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [stream.readline(None) + stream.read(None)]

        key = b"sk_" + b"live_" + b"a1B2" * 8
        written = []

        def writes(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])(key)
            return []

        class Slow(io.BytesIO):
            def read(self, size=-1):
                return super().read(min(size, 1000) if size > 0 else size)

        quiet = {"on_event": lambda e: None}
        for wrapper in (File, lambda stream: File(stream)):  # a class or a function
            environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/f", "REMOTE_ADDR": "8.8.8.8", "wsgi.file_wrapper": wrapper, "wsgi.input": io.BytesIO()}
            self.assertIsInstance(web.WSGI(files, **quiet)(environ, lambda *a: None), File)
        body = b"one\n" + b"x" * 200_000
        self.assertEqual(wsgi_call(web.WSGI(short, **quiet), "POST", body=body)["body"], body)
        self.assertEqual(wsgi_call(web.WSGI(short, **quiet), "POST", body=body, **{"wsgi.input": Slow(body)})["body"], body)
        self.assertEqual(wsgi_call(web.WSGI(short, **quiet), "HEAD", "/.env")["body"], b"")
        web.WSGI(writes, leak_mode="mask", **quiet)({"REQUEST_METHOD": "GET", "PATH_INFO": "/", "wsgi.input": io.BytesIO()}, lambda status, headers: written.append)
        self.assertTrue(written[0].startswith(b"sk_l***") and len(written[0]) == len(key))
        self.assertEqual(len(web.WSGI(lambda e, s: s("200 OK", []) and [b"x"] or [b"x"], **quiet)({"REQUEST_METHOD": "GET", "PATH_INFO": "/", "wsgi.input": io.BytesIO()}, lambda *a: None)), 1)
        self.assertEqual(wsgi_call(web.WSGI(short, **quiet), path="/.env")["headers"]["Cache-Control"], "no-store")

    def test_a_key_in_two_pieces_is_hidden(self):
        key = b"sk_" + b"live_" + b"a1B2" * 8
        for at in range(1, len(key)):
            g = guard(leak_mode="mask")
            answer = web.Answer(g, web.Request("GET", "/"), {"content-type": "application/json"})
            out = answer.feed(b'{"k":"' + key[:at]) + answer.feed(key[at:] + b'"') + answer.feed(b"}", last=True)
            self.assertEqual(len(out), len(key) + 8)
            self.assertNotIn(key[4:at] if at > 12 else key[at:], out)

    def test_asgi_details(self):
        quiet = {"on_event": lambda e: None}
        mw = web.ASGI(echo_app, **quiet)
        js = (b"content-type", b"application/json")
        attack = b'{"a":"<script>alert(1)</script>"}'
        self.assertEqual(asgi_call(mw, "POST", headers=[js], chunks=[attack])[0]["status"], 403)  # HTTP/2 needs no length
        self.assertEqual(asgi_call(mw, "POST", headers=[js, (b"content-encoding", b"gzip")], chunks=[gzip.compress(b"{}") + gzip.compress(attack)])[0]["status"], 403)
        self.assertEqual(asgi_call(mw, headers=[(b"x-forwarded-for", b"${jndi:ldap://a/b}"), (b"x-forwarded-for", b"1.1.1.1")])[0]["status"], 403)
        self.assertEqual(asgi_call(mw, "HEAD", "/.env")[-1]["body"], b"")
        asked = []

        async def early(scope, receive, send):  # answers before the body has ended
            await receive()
            asked.append(len(parts))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        for path, kind in (("/upload", b"video/mp4"), ("/live", b"application/json")):
            parts = [{"type": "http.request", "body": b"\x00\x01" if kind[:1] == b"v" else b"{", "more_body": True}] * 5

            async def receive(parts=parts):
                return parts.pop()

            async def send(message):
                pass

            scope = {"type": "http", "method": "POST", "path": path, "query_string": b"", "headers": [(b"content-type", kind)], "client": ("8.8.8.8", 1)}
            asyncio.run(web.ASGI(early, text=["/live"], **quiet)(scope, receive, send))
        self.assertEqual(asked, [4, 4])

    def test_a_store_that_does_not_work(self):
        with tempfile.TemporaryDirectory() as folder:  # on Windows it can only be deleted when no file in it is open
            bad = Path(folder) / "blocks.db"
            bad.write_bytes(b"this is no database" * 100)
            for store in (bad, Path(folder) / "none" / "blocks.db"):
                with self.assertLogs("pah.webguard", "ERROR"):
                    g = guard(store=store)
                self.assertEqual(g.before(web.Request("GET", "/.env", peer="8.8.8.8")).status, 404)
                self.assertEqual(g.before(web.Request("GET", "/", peer="8.8.8.8")).rule, "address")
            with self.assertLogs("pah.webguard", "ERROR"):
                one, two = guard(store=bad), guard(store=bad)
            bad.unlink()  # what an operator does about it, while the app runs
            for g in (one, two):
                g.store._failed = -100.0  # a second later
            self.assertIsNone(two.before(web.Request("GET", "/", peer="8.8.8.8")))
            one.before(web.Request("GET", "/.env", peer="8.8.8.8"))
            two.store._cache.clear()
            self.assertEqual(two.before(web.Request("GET", "/", peer="8.8.8.8")).rule, "address", "they share again, without a new start")
            for g in (one, two):
                g.store._db().close()

    def test_setup_mistakes_are_said_once(self):
        events = []
        g = guard(on_event=events.append)
        for _ in range(5):
            g.before(web.Request("GET", "/", headers={"x-forwarded-for": "8.8.8.8"}, peer="10.0.0.1"))
        self.assertEqual([(e["event"], e["rule"]) for e in events], [("setup", "behind a proxy, but proxies is 0: nobody can be blocked")])

    def test_a_broken_guard_lets_requests_through(self):
        for make, call in ((web.WSGI, lambda mw: wsgi_call(mw)["status"]), (web.ASGI, lambda mw: asgi_call(mw)[0]["status"])):
            def app(environ, start_response):
                start_response("200 OK", [])
                return [b"ok"]

            g = guard()
            g.judge = lambda req: 1 / 0
            with self.assertLogs("pah.webguard", "ERROR"):
                self.assertEqual(call(make(app if make is web.WSGI else echo_app, guard=g)), 200)

    def test_a_scan_is_stopped(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        mw = web.ASGI(app, on_event=lambda e: None)
        answers = [asgi_call(mw, path=f"/page-{i}")[0]["status"] for i in range(25)]
        self.assertEqual(answers, [404] * 20 + [403] * 5)


if __name__ == "__main__":
    unittest.main()
