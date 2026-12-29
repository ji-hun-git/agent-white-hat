"""`pah appsec --confirm`: an app written for the test, with each hole and beside it the same address without the hole, answers on this
computer. The checks also have to stay on this computer and to change nothing, which is what most of these tests are about."""
from __future__ import annotations

import contextlib
import html
import http.server
import io
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this
os.environ["PAH_LANG"] = "en"  # the words these tests look for, whatever the person who runs them speaks
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pah import addresses, cli, confirm  # noqa: E402
from pah.appsec import check_files  # noqa: E402

SERVER = """
const express = require("express");
const app = express();
const orders = require("./routes/orders");
app.use("/api/orders", orders);
app.get("/hello", (req, res) => { res.send(`<h1>Hello ${req.query.name}</h1>`); });
app.get("/user", async (req, res) => { const rows = await db.query("SELECT name FROM users WHERE id = " + req.query.id); res.json(rows); });
app.get("/preview", async (req, res) => { const page = await fetch(req.query.url); res.send(await page.text()); });
app.get("/admin/users", (req, res) => { db.query("SELECT * FROM users").then((rows) => res.json(rows)); });
app.get("/admin/clear", async (req, res) => { await prisma.user.deleteMany({}); res.json({}); });
app.post("/api/signup", async (req, res) => { const user = await User.create(req.body); res.json(user); });
app.get("/download", (req, res) => { res.sendFile(path.join(__dirname, "files", req.query.file)); });
"""
ORDERS = """
const router = require("express").Router();
router.get("/find", async (req, res) => { const rows = await db.query("SELECT * FROM orders WHERE place = " + req.query.place); res.json(rows); });
module.exports = router;
"""


PACKAGE = '{"name": "little-shop", "dependencies": {"express": "4"}}'


class App(http.server.BaseHTTPRequestHandler):
    """What SERVER would answer. holes: whether it has the holes that its code shows."""

    holes, asked = True, []

    def do_GET(self) -> None:
        self.asked.append(("GET", self.path, dict(self.headers)))
        at = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(at.query).items()}
        if at.path == "/hello":
            name = q.get("name", "")
            return self.say(200, "text/html", f"<h1>Hello {name if self.holes else html.escape(name)}</h1>")
        if at.path in ("/user", "/api/orders/find"):
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE users (id INTEGER, name TEXT)")
            db.execute("INSERT INTO users VALUES (1, 'Mina'), (2, 'Jun')")
            value = q.get("id") or q.get("place") or "0"
            try:
                rows = db.execute(f"SELECT name FROM users WHERE id = {value}").fetchall() if self.holes else db.execute("SELECT name FROM users WHERE id = ?", (value,)).fetchall()
            except sqlite3.Error:
                return self.say(500, "application/json", '{"error": "something went wrong"}')
            finally:
                db.close()
            return self.say(200, "application/json", json.dumps(rows))
        if at.path == "/preview":
            if self.holes and q.get("url", "").startswith("http://127.0.0.1:"):
                with contextlib.suppress(OSError), urllib.request.urlopen(q["url"], timeout=3) as r:
                    r.read()
            return self.say(200, "text/plain", "done")
        if at.path == "/admin/users":
            return self.say(200, "application/json", '[{"name": "Mina"}]') if self.holes else self.say(302, "text/plain", "", {"Location": "http://pah.invalid/login"})
        if at.path == "/download":
            return self.say(200, "application/json", PACKAGE) if self.holes and q.get("file") == "../../package.json" else self.say(404, "text/plain", "no")
        if at.path == "/.env" and self.holes:
            return self.say(200, "application/octet-stream", "STRIPE_KEY=not-shown-anywhere\nDATABASE_URL=neither\n")
        self.say(404, "text/html", "<h1>nothing here</h1>")

    def do_POST(self) -> None:
        self.asked.append(("POST", self.path, {}))
        self.say(500, "text/plain", "")

    do_PUT = do_DELETE = do_PATCH = do_POST

    def say(self, status: int, kind: str, body: str, more: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        for k, v in (more or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_) -> None:
        pass


class Running(unittest.TestCase):
    def setUp(self) -> None:
        self.here = tempfile.TemporaryDirectory()
        self.addCleanup(self.here.cleanup)
        root = Path(self.here.name)
        (root / "routes").mkdir()
        (root / "server.js").write_text(SERVER, encoding="utf-8")
        (root / "routes" / "orders.js").write_text(ORDERS, encoding="utf-8")
        (root / "package.json").write_text(PACKAGE, encoding="utf-8")

    def serve(self, holes: bool) -> str:
        kind = type("One", (App,), {"holes": holes, "asked": []})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), kind)
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.asked = kind.asked
        return f"http://127.0.0.1:{server.server_address[1]}"

    def run_it(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["appsec", self.here.name, *args])
        return code, out.getvalue(), err.getvalue()

    def verdicts(self, holes: bool, *args: str) -> dict[tuple[str, int], str]:
        _, out, _ = self.run_it("--confirm", self.serve(holes), "--json", *args)
        self.said = json.loads(out)["confirmation"]
        return {(r["rule"], r["path"], r["line"]): r["verdict"] for r in self.said["results"]}

    LINES = {"script": ("PAH-W001", "server.js", 6), "query": ("PAH-W012", "server.js", 7), "address": ("PAH-W015", "server.js", 8), "admin": ("PAH-W003", "server.js", 9),
             "file": ("PAH-W015", "server.js", 12), "mounted": ("PAH-W012", "routes/orders.js", 3)}

    def test_an_app_with_the_holes(self):
        got = self.verdicts(True)
        for what, key in self.LINES.items():
            self.assertEqual(got.get(key), "confirmed", (what, self.said))
        self.assertEqual(got.get(("PAH-W013", "/.env", 0)), "confirmed")
        self.assertNotIn("not-shown-anywhere", json.dumps(self.said))

    def test_the_same_code_in_front_of_an_app_that_answers_safely(self):
        got = self.verdicts(False)
        for what, key in self.LINES.items():
            self.assertEqual(got.get(key), "not shown", (what, self.said))
        self.assertNotIn(("PAH-W013", "/.env", 0), got)

    def test_nothing_is_sent_but_get_and_nothing_that_writes_is_asked(self):
        got = self.verdicts(True)
        self.assertEqual({m for m, _, _ in self.asked}, {"GET"})
        self.assertFalse([p for _, p, _ in self.asked if p.startswith(("/admin/clear", "/api/signup"))], self.asked)
        self.assertEqual(got.get(("PAH-W006", "server.js", 11)), "not tried")
        self.assertFalse([p for _, p, _ in self.asked if "OR" in urllib.parse.unquote_plus(p).split()], "a condition with OR could change every row")
        self.assertLessEqual(self.said["requests"], confirm.MOST)

    def test_a_header_of_an_ordinary_user_goes_along(self):
        self.verdicts(True, "--header", "Cookie: session=abc")
        self.assertTrue(all(h.get("Cookie") == "session=abc" for _, _, h in self.asked))
        code, _, err = self.run_it("--confirm", self.serve(True), "--header", "no colon")
        self.assertEqual(code, 2)
        self.assertIn("--header", err)

    def test_the_text_says_what_was_done_in_both_languages(self):
        url = self.serve(True)
        _, out, _ = self.run_it("--confirm", url)
        self.assertIn("CONFIRMED  server.js:7", out)
        self.assertIn("Not shown is not safe", out)
        _, out, _ = self.run_it("--confirm", url, "--lang", "ko")
        self.assertIn("확인됨  server.js:7", out)
        self.assertIn("값이 쿼리의 일부가 됨", out)

    def test_without_the_option_nothing_is_asked(self):
        self.serve(True)
        with mock.patch.object(socket, "create_connection", side_effect=AssertionError("a connection")):
            _, out, _ = self.run_it("--json")
        self.assertNotIn("confirmation", json.loads(out))
        self.assertEqual(self.asked, [])


class NoProofTest(unittest.TestCase):
    """Answers that look a little like a hole and are none."""

    class Fake:
        def __init__(self, answer, headers=None) -> None:
            self.answer, self.headers = answer, headers or {}

        def get(self, path, query=None):
            return self.answer(next(iter((query or {}).values()), ""), path)

    ROUTE = addresses.Route("GET", "/find", "x.js", 1, 2, ("q",))

    def test_a_search_that_takes_the_words_for_words(self):
        def search(q, _path):
            return confirm.Answer(200, "application/json", json.dumps([w for w in ("one", "1=1", "and more") if any(p in w for p in q.split())]))
        self.assertEqual(confirm._query(self.Fake(search), self.ROUTE, None, [])[0], "not shown")

    def test_a_page_that_is_never_the_same_twice(self):
        n = iter(range(1000))
        self.assertEqual(confirm._query(self.Fake(lambda q, p: confirm.Answer(200, "text/html", "ab"[next(n) % 2] * 9)), self.ROUTE, None, [])[0], "not shown")

    def test_an_app_that_fails_at_everything(self):
        self.assertEqual(confirm._query(self.Fake(lambda q, p: confirm.Answer(500, "text/html", "SQLSTATE[08006] no connection")), self.ROUTE, None, [])[0], "not shown")

    def test_a_tag_in_an_answer_that_is_no_page(self):
        self.assertEqual(confirm._script(self.Fake(lambda q, p: confirm.Answer(200, "application/json", q)), self.ROUTE, None, [])[0], "not shown")

    def test_an_admin_page_that_every_address_shows(self):
        self.assertEqual(confirm._admin(self.Fake(lambda q, p: confirm.Answer(200, "text/html", "<div id=root></div>")), self.ROUTE, None, [])[0], "not shown")

    def test_a_sign_in_is_said(self):
        away = self.Fake(lambda q, p: confirm.Answer(302, "text/html", "", "/login"))
        for way in (confirm._query, confirm._script, confirm._admin):
            verdict, said, _ = way(away, self.ROUTE, None, [])
            self.assertEqual(verdict, "not shown")
            self.assertIn("--header", said)


class OnlyHereTest(unittest.TestCase):
    def test_other_computers_are_refused_before_anything_is_sent(self):
        with mock.patch.object(socket, "create_connection", side_effect=AssertionError("a connection")):
            for url in ("https://example.com", "http://192.168.0.10:3000", "http://10.0.0.1", "http://169.254.169.254/", "http://0.0.0.0:3000", "http://localhost.example.com", "http://127.0.0.1.example.com:80",
                        "http://user:pw@localhost:3000", "ftp://localhost", "http://[2001:db8::1]:3000", "http://localhost@example.com/", "http://example.com#localhost", ""):
                with self.assertRaises(confirm.NotLocal, msg=url):
                    confirm.local(url)

    def test_a_name_that_leads_elsewhere(self):
        with mock.patch.object(socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 80)), (2, 1, 6, "", ("192.0.2.7", 80))]), \
                mock.patch.object(socket, "create_connection", side_effect=AssertionError("a connection")), self.assertRaises(confirm.NotLocal):
            confirm.local("http://app.localhost:3000")

    def test_nothing_is_running_there(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with self.assertRaises(ConnectionError):
            confirm.local(f"http://127.0.0.1:{port}")

    def test_it_stops_after_so_many_requests(self):
        visitor = confirm.Visitor.__new__(confirm.Visitor)
        visitor.sent, visitor.clock, visitor.began = confirm.MOST, lambda: 0.0, 0.0
        self.assertIsNone(visitor.get("/"))
        visitor.sent, visitor.clock = 0, lambda: confirm.SECONDS + 1
        self.assertIsNone(visitor.get("/"))


def addresses_of(files: dict[str, str]) -> addresses.Addresses:
    seen: list = []
    check_files({k: v.encode() for k, v in files.items()}, seen=seen)
    return addresses.Addresses(seen[-1])


class RouteTest(unittest.TestCase):
    def leads(self, files: dict[str, str], path: str, words: str) -> list[tuple[str, str]]:
        line = next(n for n, x in enumerate(files[path].splitlines(), 1) if words in x)
        return [(r.method, r.path) for r in addresses_of(files).leading_to(path, line)]

    def test_a_controller_a_helper_and_a_template(self):
        files = {
            "server.js": 'const express = require("express");\nconst app = express();\nconst api = require("./routes");\napp.use("/api", api);\n',
            "routes/index.js": 'const router = require("express").Router();\nconst notes = require("../controllers/notes");\n'
                               'router.route("/notes/:id").get(notes.show).post(notes.change);\nrouter.get("/search", notes.search);\nmodule.exports = router;\n',
            "controllers/notes.js": 'const store = require("../store/notes");\nexports.show = async (req, res) => {\n  res.json(await store.oneNote(req.params.id));\n};\n'
                                    'exports.change = async (req, res) => {\n  res.json(await store.changeNote(req.params.id, req.body.text));\n};\n'
                                    'exports.search = async (req, res) => {\n  const { q } = req.query;\n  res.render("found", { q });\n};\n',
            "store/notes.js": 'exports.oneNote = async (id) => {\n  return db.query("SELECT * FROM notes WHERE id = " + id);\n};\n'
                              'exports.changeNote = async (id, text) => {\n  return db.query("UPDATE notes SET text = \'" + text + "\' WHERE id = " + id);\n};\n',
            "views/found.ejs": "<h1>Results</h1>\n<p><%- q %></p>\n",
        }
        self.assertEqual(self.leads(files, "controllers/notes.js", "oneNote"), [("GET", "/api/notes/:id")])
        self.assertEqual(self.leads(files, "store/notes.js", "SELECT"), [("GET", "/api/notes/:id")])
        self.assertEqual(self.leads(files, "store/notes.js", "UPDATE"), [("POST", "/api/notes/:id")])
        self.assertEqual(self.leads(files, "views/found.ejs", "<%-"), [("GET", "/api/search")])
        self.assertEqual(next(r.asks for r in addresses_of(files).routes if r.path == "/api/search"), ("q",))

    def test_flask_fastapi_and_django(self):
        flask = {"app.py": "from flask import Flask\nfrom shop import shop\napp = Flask(__name__)\napp.register_blueprint(shop, url_prefix='/shop')\n",
                 "shop.py": "from flask import Blueprint, request\nshop = Blueprint('shop', __name__)\n\n@shop.route('/find')\ndef find():\n    word = request.args.get('word')\n    return word\n"}
        self.assertEqual(self.leads(flask, "shop.py", "return word"), [("GET", "/shop/find")])
        fast = {"app/main.py": "from fastapi import FastAPI\nfrom app.api import users\nfrom app.config import settings\napp = FastAPI()\napp.include_router(users.router, prefix=settings.API_V1)\n",
                "app/config.py": "class Settings:\n    API_V1: str = '/api/v1'\nsettings = Settings()\n",
                "app/api/users.py": "from fastapi import APIRouter\nrouter = APIRouter(prefix='/users')\n\n@router.get('/{user_id}')\ndef one(user_id: int, full: bool = False):\n    return user_id\n"}
        self.assertEqual(self.leads(fast, "app/api/users.py", "return user_id"), [("GET", "/api/v1/users/{user_id}")])
        self.assertEqual(addresses_of(fast).routes[0].asks, ("full",))
        django = {"site/urls.py": "from django.urls import include, path\nurlpatterns = [\n    path('notes/', include('notes.urls')),\n]\n",
                  "notes/urls.py": "from django.conf.urls import url\nfrom . import views\nurlpatterns = [\n    url(r'^(?P<pk>\\d+)/$', views.one, name='one'),\n    url(r'^all/$', views.AllNotes.as_view()),\n]\n",
                  "notes/views.py": "from django.shortcuts import render\nfrom django.views.generic import ListView\n\ndef one(request, pk):\n    return render(request, 'one.html', {'pk': pk})\n\n"
                                    "class AllNotes(ListView):\n    template_name = 'all.html'\n",
                  "notes/templates/all.html": "<ul>\n{{ notes|safe }}\n</ul>\n"}
        self.assertEqual(self.leads(django, "notes/views.py", "return render"), [("ANY", "/notes/<pk>/")])
        self.assertEqual(self.leads(django, "notes/templates/all.html", "safe"), [("ANY", "/notes/all/")])

    def test_what_a_request_would_change_is_known(self):
        body = 'const express = require("express");\nconst app = express();\napp.get("/a/:id", async (req, res) => {{ {} }});\n'
        for code, writes in (("await prisma.note.delete({ where: { id: req.params.id } }); res.json({})", True), ("await removeNote(req.params.id); res.json({})", True),
                             ("await db.query('DELETE FROM notes WHERE id = ' + req.params.id); res.json({})", True), ("res.json(await prisma.note.findUnique({ where: { id: req.params.id } }))", False),
                             ("const db = createClient(url, key); const seen = new Set(); res.set('x', '1'); res.sendFile(p)", False)):
            routes = addresses_of({"server.js": body.format(code)}).routes
            self.assertEqual([r.writes for r in routes], [writes], code)

    def test_values_in_an_address(self):
        for path in ("/orders/:id/items", "/orders/[id]/items", "/orders/{id}/items", "/orders/<int:id>/items"):
            route = addresses.Route("GET", path, "x", 1, 2)
            self.assertEqual(route.held, ["id"])
            self.assertEqual(route.at({}), "/orders/1/items")
            self.assertEqual(route.at({"id": "../a b"}), "/orders/..%2Fa%20b/items")


if __name__ == "__main__":
    unittest.main()
