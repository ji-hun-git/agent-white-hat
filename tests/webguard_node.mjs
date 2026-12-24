// The Node.js half of tests/test_webguard.py, which runs it: the shared vectors, and the middleware in real servers.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import { gzipSync } from "node:zlib";
import { Guard, leaks, proxy, webguard } from "../web/pah-webguard.mjs";

const quiet = { onEvent() {} };
const { requests, scenarios } = JSON.parse(readFileSync(new URL("./webguard_vectors.json", import.meta.url), "utf8"));
const asked = (r) => {
  const [path, ...rest] = r.url.split("?");
  return { method: r.method, path, query: rest.join("?"), headers: r.headers ?? {}, peer: r.peer ?? "", body: r.body64 ? Buffer.from(r.body64, "base64") : Buffer.from(r.body ?? ""), cut: r.cut ?? false };
};

const listen = (server) => new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
function send(port, { method = "GET", path = "/", headers = {}, chunks = [] } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ port, host: "127.0.0.1", method, path, headers, agent: false }, (res) => {
      const parts = [];
      res.on("data", (c) => parts.push(c)).on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(parts).toString() }));
    }).on("error", reject);
    (async () => { for (const c of chunks) { req.write(c); await new Promise((r) => setTimeout(r, 5)); } req.end(); })();
  });
}
const echo = (req, res) => {
  const parts = [];
  req.on("data", (c) => parts.push(c)).on("end", () => { res.setHeader("content-type", "text/plain"); res.end(`${req.method} ${req.url} ${Buffer.concat(parts).length}`); });
};

const tests = {
  "shared requests"() {
    const guard = new Guard(quiet);
    for (const r of requests) assert.equal(guard.judge(asked(r)), r.want, JSON.stringify(r));
  },
  "shared scenarios"() {
    for (const s of scenarios) {
      let now = 0;
      const guard = new Guard({ ...quiet, ...s.options, clock: () => 1000 + now });
      for (const [n, step] of s.steps.entries()) {
        now = step.at;
        for (let i = 0; i < (step.repeat ?? 1); i++) {
          const req = asked(step), decision = guard.before(req);
          assert.equal(decision?.status ?? null, step.want, `${s.name}, step ${n}, time ${i}`);
          if (!decision && step.status) guard.after(req, step.status, step.answer);
        }
      }
    }
  },
  async "the app gets the whole body, however it arrives"() {
    const server = http.createServer(webguard(quiet).node(echo)), port = await listen(server);
    const headers = { "content-type": "text/plain" };
    assert.equal((await send(port, { method: "POST", headers, chunks: ["a".repeat(10)] })).text, "POST / 10");
    assert.equal((await send(port, { method: "POST", headers, chunks: ["ab", "cd", "ef"] })).text, "POST / 6");
    assert.equal((await send(port, { method: "POST", headers: { ...headers, "content-length": 6 }, chunks: ["ab", "cd", "ef"] })).text, "POST / 6");
    assert.equal((await send(port, { method: "POST", headers, chunks: Array(5).fill("x".repeat(50_000)) })).text, "POST / 250000");
    assert.equal((await send(port, { method: "POST", headers: { ...headers, "content-length": 300_000 }, chunks: ["x".repeat(300_000)] })).text, "POST / 300000");
    assert.equal((await send(port, { method: "POST" })).text, "POST / 0");
    server.close();
  },
  async "bodies are judged, also in pieces"() {
    const server = http.createServer(webguard(quiet).node(echo)), port = await listen(server);
    const headers = { "content-type": "application/json" };
    assert.equal((await send(port, { method: "POST", headers, chunks: ['{"a":"<scr', 'ipt>alert(1)</script>"}'] })).status, 403);
    assert.equal((await send(port, { method: "POST", headers, chunks: ['{"a":"fine"}'] })).status, 200);
    server.close();
  },
  async "keys in answers are reported and hidden"() {
    const key = "sk_" + "live_" + "a1B2".repeat(8), events = [], server = http.createServer(webguard({ leakMode: "mask", onEvent: (e) => events.push(e) }).node((req, res) => {
      if (req.url === "/bin") { res.writeHead(200, { "content-type": "application/octet-stream" }); return res.end(key); }
      if (req.url === "/array") { res.writeHead(200, ["content-type", "text/html"]); return res.end(key); }
      const text = JSON.stringify({ key });
      res.writeHead(200, { "content-type": "application/json", "content-length": text.length });
      res.write(text.slice(0, 2)); res.end(text.slice(2));
    })), port = await listen(server);
    const { text } = await send(port);
    assert.ok(text.startsWith('{"key":"sk_l***') && !text.includes(key), text);
    assert.equal((await send(port, { path: "/bin" })).text, key);
    assert.deepEqual(events.map((e) => [e.event, e.rule]), [["leak", "Stripe secret key"]]);
    assert.ok(!JSON.stringify(events).includes(key));
    server.close();
  },
  "every kind of key is found"() {
    const c = (n) => "aB3".repeat(100).slice(0, n);
    for (const [name, text] of [["Anthropic key", `sk-ant-api03-${c(40)}`], ["AWS key", `AK${"IA"}${"A1B2".repeat(4)}`], ["GitHub token", `gh${"p_"}${c(36)}`], ["database password", `postgres://app:${c(12)}@db.internal/app`]]) {
      assert.deepEqual(leaks(`x "${text}" y`).map((f) => f[0]), [name]);
    }
    assert.deepEqual(leaks("see sk-learn, https://user:pw@x and postgres://localhost/app"), []);
  },
  async "made-up keys give the thief away"() {
    let now = 0;
    const guard = new Guard({ ...quiet, canary: "a secret", clock: () => 1000 + now });
    const probe = guard.before(asked({ method: "GET", url: "/.env", peer: "8.8.8.8" }));
    assert.equal(probe.status, 200);
    const [, token] = probe.decoy.match(/=(\w{3}_\w{3,4}_[0-9a-f]{32})\n/);
    const other = asked({ method: "GET", url: "/api", peer: "9.9.9.9", headers: { authorization: `Bearer ${token}` } });
    assert.equal(guard.before(other).rule, "canary");
    assert.equal(guard.before(asked({ method: "GET", url: "/", peer: "9.9.9.9" })).rule, "address");
    assert.equal(guard.before(asked({ method: "GET", url: `/?k=${token.slice(0, -32)}${"0".repeat(32)}`, peer: "9.9.9.8" })), null);
  },
  async "a broken guard lets requests through"() {
    const guard = new Guard(quiet), log = console.error;
    guard.judge = () => { throw new Error("boom"); };
    console.error = () => {};
    const server = http.createServer(webguard({ guard }).node(echo)), port = await listen(server);
    assert.equal((await send(port)).status, 200);
    console.error = log;
    server.close();
  },
  async "fetch-style handlers"() {
    const seen = [], handle = webguard({ ...quiet, leakMode: "mask" }).fetch(async (req) => { const text = req.body ? await req.text() : ""; seen.push(text.length); return new Response(`got ${text.length} gh${"p_"}${"a1".repeat(18)}`, { headers: { "content-type": "text/plain" } }); }, { address: () => "8.8.8.8" });
    const post = (body) => handle(new Request("https://app.example/x?y=1", { method: "POST", body, headers: { "content-type": "application/x-www-form-urlencoded" } }));
    const ok = await post("a=hello");
    assert.match(await ok.text(), /^got 7 ghp_\*{36}$/);
    assert.equal((await post(`a=${"x".repeat(200_000)}`)).status, 200);
    assert.deepEqual(seen, [7, 200_002]);
    assert.equal((await post("a=%3Cscript%3E")).status, 403);
    assert.equal((await handle(new Request("https://app.example/.env"))).status, 404);
    assert.equal((await handle(new Request("https://app.example/"))).status, 403);
  },
  async "in front of another program, WebSockets included"() {
    const app = http.createServer((req, res) => (req.url === "/who" ? res.end(req.headers["x-forwarded-for"]) : echo(req, res)));
    app.on("upgrade", (req, socket) => { socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-App: 1\r\n\r\n"); socket.pipe(socket); });
    const front = proxy(String(await listen(app)), quiet), port = await listen(front);
    assert.equal((await send(port, { method: "POST", path: "/a?b=1", chunks: ["x".repeat(100_000), "y"] })).text, "POST /a?b=1 100001");
    assert.equal((await send(port, { path: "/.env" })).status, 404);
    assert.equal((await send(port, { path: "/who", headers: { "x-forwarded-for": "8.8.8.8" } })).text, "127.0.0.1");
    const talk = (path) => new Promise((resolve) => {
      const s = net.connect(port, "127.0.0.1", () => s.write(`GET ${path} HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`));
      let text = "";
      s.on("data", (d) => { const first = !text; text += d; if (first && text.includes(" 101 ")) s.write("ping"); if (text.endsWith("ping")) s.end(); }).on("close", () => resolve(text));
    });
    assert.match(await talk("/live"), /^HTTP\/1\.1 101[\s\S]*X-App: 1[\s\S]*ping$/);
    assert.match(await talk("/live?q=<script>"), /^HTTP\/1\.1 403/);
    app.close(); app.closeAllConnections();
    assert.equal((await send(port)).status, 502);
    front.close();
  },
  async "no request and no answer stops the proxy"() {
    const odd = {
      "/trailer": "HTTP/1.1 200 OK\r\nTrailer: X-A\r\nContent-Length: 2\r\n\r\nok", "/reason": "HTTP/1.1 200 O\x01K\r\nContent-Length: 2\r\n\r\nok", "/zero": "HTTP/1.1 000 X\r\nContent-Length: 2\r\n\r\nok",
      "/header": "HTTP/1.1 200 OK\r\nX: a\x01b\r\nContent-Length: 2\r\n\r\nok", "/101": "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n", "/cut": "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nok",
    };
    const app = http.createServer((req, res) => (odd[req.url] ? req.socket.end(Buffer.from(odd[req.url], "latin1")) : echo(req, res)));
    const front = proxy(String(await listen(app)), quiet), port = await listen(front), log = console.error;
    console.error = () => {};
    const raw = (text, reset = false) => new Promise((resolve) => {
      let got = "";
      const s = net.connect(port, "127.0.0.1", () => { s.write(Buffer.from(text, "latin1")); if (reset) setTimeout(() => s.resetAndDestroy(), 2); });
      s.on("data", (d) => (got += d.toString("latin1"))).on("error", () => {}).on("close", () => resolve(got.split("\r\n")[0]));
    });
    const H = "Host: a\r\nConnection: close\r\n", UP = "Host: a\r\nConnection: Upgrade\r\nUpgrade: ";
    assert.deepEqual(await Promise.all(Object.keys(odd).map((path) => raw(`GET ${path} HTTP/1.1\r\n${H}\r\n`))), ["HTTP/1.1 200 OK", ...Array(4).fill("HTTP/1.1 502 Bad Gateway"), "HTTP/1.1 200 OK"]);
    assert.equal(await raw(`GET / HTTP/1.1\r\n${H}Trailer: x\r\n\r\n`), "HTTP/1.1 200 OK");
    assert.equal(await raw(`POST / HTTP/1.1\r\n${H}Trailer: x\r\nContent-Length: 1\r\n\r\na`), "HTTP/1.1 200 OK");
    for (let i = 0; i < 10; i++) await raw(`GET /.env HTTP/1.1\r\n${UP}websocket\r\n\r\n${"a".repeat(100_000)}`, true);
    // an offer to change the protocol is answered like any request, and its body is judged
    assert.equal(await raw(`GET /x HTTP/1.1\r\n${UP}h2c\r\nConnection: close\r\n\r\n`), "HTTP/1.1 200 OK");
    assert.match(await raw(`POST /x HTTP/1.1\r\n${UP}x\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 33\r\n\r\n{"q":"<script>alert(1)</script>"}`), / 40[03] /);
    assert.equal(await raw(`GET /no HTTP/1.1\r\n${UP}websocket\r\n\r\n`), "HTTP/1.1 200 OK"); // the app does not want to
    assert.equal((await send(port)).status, 200);
    console.error = log;
    front.close(); app.close(); app.closeAllConnections();
  },
  async "the proxy changes nothing else"() {
    let got;
    const app = http.createServer((req, res) => {
      got = req;
      req.resume().on("end", () => {
        if (req.url === "/hints") res.writeEarlyHints({ link: "</a.css>; rel=preload" });
        res.setHeader("set-cookie", ["a=1", "b=2"]);
        res.write("x");
        res.addTrailers({ "x-sum": "1" });
        res.end(JSON.stringify(req.trailers));
      });
    });
    const target = await listen(app), front = proxy(String(target), quiet), port = await listen(front);
    const ask = (path, headers, trailers) => new Promise((resolve) => {
      const early = [], req = http.request({ port, host: "127.0.0.1", method: "POST", path, headers, agent: false }, (res) => { let text = ""; res.on("data", (d) => (text += d)).on("end", () => resolve({ text, early, res })); });
      req.on("information", (i) => early.push(i.statusCode));
      if (trailers) { req.write("a"); req.addTrailers(trailers); }
      req.end();
    });
    const { text, early, res } = await ask("/hints", { "transfer-encoding": "chunked", trailer: "x-s" }, { "x-s": "1" });
    assert.deepEqual([text, early, res.trailers, res.headers["set-cookie"]], ['x{"x-s":"1"}', [103], { "x-sum": "1" }, ["a=1", "b=2"]]);
    await ask("/", { "content-length": 0, "x-real-ip": "1.1.1.1", "x_forwarded_for": "1.1.1.1", forwarded: "for=1.1.1.1", "x-forwarded-for": "1.1.1.1", "x-other": "1", te: "trailers", "proxy-connection": "x" });
    assert.deepEqual([got.headers["x-forwarded-for"], got.headers["x-other"], got.headers["content-length"]], ["127.0.0.1", "1", "0"]);
    for (const name of ["x-real-ip", "x_forwarded_for", "forwarded", "te", "proxy-connection", "transfer-encoding"]) assert.equal(got.headers[name], undefined, name);
    front.close(); app.close(); app.closeAllConnections();
  },
  async "the proxy keeps to what was asked"() {
    const count = {}, big = "x".repeat(60_000);
    const app = http.createServer((req, res) => {
      count[req.url] = (count[req.url] ?? 0) + 1;
      if (req.url === "/headers") return res.setHeader("content-security-policy", big).end("ok");
      if (req.url === "/reset" && count["/reset"] > 1) return req.socket.resetAndDestroy(); // the work is done, the answer is lost
      if (req.url === "/large") return res.writeHead(413, { connection: "close" }).end("too large");
      if (req.url === "/slow") return setTimeout(() => res.end("slow"), 150);
      return req.resume().on("end", () => res.end("ok"));
    });
    const front = proxy(String(await listen(app)), quiet), port = await listen(front), log = console.error;
    console.error = () => {};
    const crowd = send(port, { path: "/slow" });
    const raw = (text) => new Promise((resolve) => { let got = ""; net.connect(port, "127.0.0.1").on("connect", function () { this.write(text); }).on("data", (d) => (got += d)).on("error", () => {}).on("close", () => resolve(got)); });
    // a second request that asks for another protocol while the first one is being answered
    for (const kind of ["websocket", "h2c"]) assert.match(await raw(`GET /slow HTTP/1.1\r\nHost: a\r\n\r\nGET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: ${kind}\r\n\r\n`), /^HTTP\/1\.1 200 OK[\s\S]*?\r\n\r\nslow(?:$|HTTP\/1\.1 200 OK)/);
    assert.equal((await crowd).text, "slow");
    const wide = await new Promise((resolve, reject) => http.get({ port, host: "127.0.0.1", path: "/headers", maxHeaderSize: 100_000, agent: false }, (res) => resolve(res.resume())).on("error", reject));
    assert.deepEqual([wide.statusCode, wide.headers["content-security-policy"].length], [200, big.length]);
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    const act = () => new Promise((resolve) => http.request({ port, host: "127.0.0.1", method: "POST", path: "/reset", agent, headers: { "content-length": 0 } }, (res) => { res.resume().on("end", () => resolve(res.statusCode)); }).end());
    assert.deepEqual([await act(), await act(), count["/reset"]], [200, 502, 2]); // never sent a second time
    assert.equal((await send(port, { method: "POST", path: "/large", chunks: ["x".repeat(20_000)] })).status, 413);
    agent.destroy(); console.error = log;
    front.close(); app.close(); app.closeAllConnections();
  },
  async "bodies in every form"() {
    const attack = '{"a":"<script>alert(1)</script>"}', js = { "content-type": "application/json" };
    const server = http.createServer(webguard(quiet).node(echo)), port = await listen(server);
    assert.equal((await send(port, { method: "POST", headers: { ...js, "content-encoding": "gzip" }, chunks: [Buffer.concat([gzipSync("{}"), gzipSync(attack)])] })).status, 403);
    assert.equal((await send(port, { method: "POST", headers: { ...js, "content-encoding": "gzip" }, chunks: [gzipSync(" ".repeat(50_000_000))] })).status, 200);
    server.close();
    const parsed = http.createServer((req, res) => { req.resume().on("end", () => { req.body = JSON.parse(req.url === "/bad" ? attack : '{"a":"it\'s fine & good"}'); webguard(quiet)(req, res, () => res.end("app")); }); }), p2 = await listen(parsed);
    assert.equal((await send(p2, { method: "POST", path: "/bad", headers: js, chunks: ["{}"] })).status, 403); // a body parser ran first
    assert.equal((await send(p2, { method: "POST", path: "/good", headers: js, chunks: ["{}"] })).status, 200);
    parsed.close();
    const two = http2.createServer(webguard(quiet).node(echo)), client = http2.connect(`http://127.0.0.1:${await listen(two)}`);
    const status = (headers, body) => new Promise((resolve) => { const s = client.request({ ":method": "POST", ":path": "/", ...headers }); s.on("response", (h) => { s.resume(); resolve(h[":status"]); }); s.end(body); });
    assert.deepEqual([await status(js, attack), await status(js, "{}")], [403, 200]);
    client.close(); two.close();
  },
  "long runs of one thing are judged quickly"() {
    const guard = new Guard({ onEvent() {} });
    for (const unit of ["\n", "\r\n", " ", ".", ". ", "\t", "/", "../", "a b ../c ", "<!entity ", "<iframe ", '"', "\\", "{%", "'", ";", "&", "content-disposition: ", "filename=", "[", "*", "--", "%2", "\0", "etc/ a "]) {
      const text = unit.repeat(Math.ceil(130_000 / unit.length)).slice(0, 130_000);
      for (const [kind, body] of [["application/x-www-form-urlencoded", `a=${text}x`], ["application/json", JSON.stringify({ a: `${text}x` })], ["application/json", `{"a":"${text}x`], ["text/plain", `${text}x`], ["", `<${text}x`],
        ["multipart/form-data; boundary=b", `--b\r\nContent-Disposition: form-data; name="a"${text}\r\n\r\n${text}\r\n--b--`]]) {
        let best = 9e9;
        for (let i = 0; i < 3 && best > 400; i++) {
          const started = performance.now();
          guard.judge({ method: "POST", path: "/x", query: "", headers: { "content-type": kind }, peer: "", body: Buffer.from(body) });
          best = Math.min(best, performance.now() - started);
        }
        assert.ok(best < 400, `${kind || "no type"}: ${JSON.stringify(unit)} takes ${Math.round(best)} ms`);
      }
    }
  },
  async "blanks in front of a body that calls itself a picture"() {
    const evil = `{"q":"1' UNION SELECT password FROM users-- "}`, server = http.createServer(webguard({ ...quiet }).node((req, res) => { req.resume(); req.on("end", () => res.end("ok")); })), port = await listen(server);
    const pieces = (list) => new Promise((done) => {
      const link = net.connect(port, "127.0.0.1");
      let out = "";
      link.on("data", (d) => { out += d; }).on("error", () => {}).on("close", () => done(Number(out.split(" ")[1])));
      link.write("POST /api HTTP/1.1\r\nHost: x\r\nContent-Type: image/png\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
      const next = () => { const one = list.shift(); link.write(one === undefined ? "0\r\n\r\n" : `${Buffer.byteLength(one).toString(16)}\r\n${one}\r\n`); if (one !== undefined) setTimeout(next, 15); };
      next();
    });
    for (const list of [[evil], [" ", evil], [" ".repeat(300) + evil], [" ", "{", evil.slice(1)], ["q", "=1' UNION SELECT password FROM users-- "]]) assert.equal(await pieces([...list]), 403, JSON.stringify(list));
    for (const list of [["hello there"], [" ", "%PDF-1.7 x"]]) assert.equal(await pieces([...list]), 200, JSON.stringify(list));
    const body = new ReadableStream({ start(c) { c.enqueue(Buffer.from(" ")); c.enqueue(Buffer.from(evil)); c.close(); } });
    const answer = await webguard({ ...quiet }).fetch(async () => new Response("ok"))(new Request("http://x/api", { method: "POST", headers: { "content-type": "image/png" }, body, duplex: "half" }));
    assert.equal(answer.status, 403);
    server.close();
  },
  async "a body in thousands of pieces does not hold the server"() {
    const server = http.createServer(webguard({ ...quiet }).node((req, res) => { req.resume(); req.on("end", () => res.end("ok")); })), port = await listen(server), started = performance.now();
    await new Promise((done) => {
      const link = net.connect(port, "127.0.0.1");
      link.on("data", () => link.end()).on("error", done).on("close", done);
      link.write(`POST /up HTTP/1.1\r\nHost: x\r\nContent-Type: image/png\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\n{\r\n${"1\r\n \r\n".repeat(32_000)}0\r\n\r\n`);
    });
    assert.ok(performance.now() - started < 5000, `${Math.round(performance.now() - started)} ms`);
    server.close();
  },
  "one visitor does not lock out a whole CDN"() {
    const asks = (guard, path, by, peer = "172.68.10.20") => guard.before({ method: "GET", path, query: "", headers: by ? { "x-forwarded-for": by } : {}, peer, body: Buffer.alloc(0) });
    const guard = new Guard({ onEvent() {} });
    assert.equal(asks(guard, "/.env", "198.51.100.7, 8.8.4.4").status, 404);
    assert.equal(asks(guard, "/", "8.8.4.4").rule, "address");
    assert.equal(asks(guard, "/", "9.9.9.9"), null);
    assert.equal(asks(guard, "/.env", "", "9.9.9.10").status, 404);
    assert.equal(asks(guard, "/", "", "9.9.9.10").rule, "address");
  },
  "what is remembered of logins has an end"() {
    let now = 1000;
    const guard = new Guard({ onEvent() {}, clock: () => now }), kept = () => [...guard.seen.values()].reduce((n, s) => n + s.logins.size, 0);
    const tries = (peer, name) => guard.before({ method: "POST", path: "/login", query: "", headers: { "content-type": "application/x-www-form-urlencoded" }, peer, body: Buffer.from(`username=${name}&password=x`) });
    for (let a = 0; a < 300; a++) for (let n = 0; n < 200; n++) tries(`8.${a >> 8}.${a & 255}.9`, `u${n}`);
    assert.ok(kept() <= Guard.MAX_ACCOUNTS && guard.accounts === kept(), `${guard.accounts} ${kept()}`);
    now += 3600;
    for (let n = 0; n < 200; n++) tries("9.9.9.9", `v${n % 9}`);
    for (let a = 0; a < 200; a++) tries(`9.9.8.${a}`, "x");
    assert.ok(guard.seen.size <= 201 && guard.accounts === kept(), `${guard.seen.size} ${guard.accounts} ${kept()}`);
  },
  async "a key in two pieces is hidden"() {
    const key = `sk_${"live_"}${"a1B2".repeat(8)}`, server = http.createServer(webguard({ ...quiet, leakMode: "mask" }).node((req, res) => { res.write(`{"k":"${key.slice(0, 20)}`); setTimeout(() => res.end(`${key.slice(20)}"}`), 5); })), port = await listen(server);
    const { text } = await send(port, { headers: { "accept-encoding": "gzip" } });
    assert.ok(text.length === key.length + 8 && text.startsWith('{"k":"sk_l***') && !text.includes(key.slice(20)), text);
    server.close();
  },
};

let bad = 0;
for (const [name, test] of Object.entries(tests)) {
  try { await test(); console.log(`ok   ${name}`); } catch (e) { bad++; console.log(`FAIL ${name}\n${e.stack}`); }
}
process.exit(bad ? 1 : 0);
