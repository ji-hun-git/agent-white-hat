# The web guard

Most of agent-white-hat looks after the computer you build on. The web guard looks after the app you put online: it refuses attack requests,
stops scanners and password guessing, and reports keys that leak in your answers. It is one file with no dependencies, it runs inside your
own process or in front of it, and it makes no network calls: no account, no cloud, nothing about your visitors leaves your machine.

It comes in two engines that give the same answers:

| Your app | What to add |
| --- | --- |
| FastAPI, Starlette, any ASGI app | `from pah.webguard import ASGI` and `app.add_middleware(ASGI)` |
| Flask, Django, any WSGI app | `from pah.webguard import WSGI` and `app.wsgi_app = WSGI(app.wsgi_app)` (Django: wrap `get_wsgi_application()`) |
| Express, Connect, Polka | `import { webguard } from "./pah-webguard.mjs"` and `app.use(webguard())`, before the routes and body parsers |
| `node:http` | `http.createServer(webguard().node(handler))` |
| Hono, Bun, Deno and other fetch-style handlers | `export default { fetch: webguard().fetch(handler) }` |
| Anything else (Go, PHP, Ruby, Java, a container you did not write) | `node pah-webguard.mjs --listen 8080 --to 3000` puts the guard in front as a proxy, WebSockets included |

For Node.js copy [`web/pah-webguard.mjs`](../web/pah-webguard.mjs) and [`web/webguard.json`](../web/webguard.json) into your project.

## Start by watching

```python
app.add_middleware(ASGI, mode="observe")   # or webguard({ mode: "observe" }), or --observe
```

In this mode it reports what it would refuse and refuses nothing. Run it for a few days, read the log lines (`pah.webguard` in Python,
standard error in Node.js), put the paths that take code or raw HTML into `text`, then take the option away.

## What it does

| | |
| --- | --- |
| **Files an app never serves** | `/.env`, `/.git/config`, database dumps, backups and keys are answered with 404 and the address is blocked for ten minutes |
| **Attacks in a request** | SQL injection, script injection, path traversal, commands, JNDI, XXE, templates, SSRF to cloud metadata, NoSQL operators, prototype pollution and more, in the path, the query, the cookies, the headers and the body (JSON, forms, multipart, XML, plain text; gzip, deflate and, in Node.js, brotli), after undoing the usual disguises: double encoding, full-width letters, SQL comments, HTML entities, escapes |
| **Programs sent as uploads** | A file whose name a web server may run (`avatar.php`, `a.jsp`, `photo.php.jpg`, `.htaccess`, `web.config`). A site for source code lists its upload path in `text` |
| **A path hidden in a header** | `X-Original-URL` and `X-Rewrite-URL` make some frameworks serve another page than the one that was checked. They are judged like the path, and refused when they name another one and no proxy of yours (`proxies`) could have set them |
| **Scanners** | An address that keeps asking for pages that do not exist, above all pages of software you do not run, is blocked for ten minutes |
| **Password guessing** | Ten refused logins of one account in five minutes, counted when they come in, so that a hundred at once do not slip past; HTTP Basic counts on every page |
| **Keys in your answers** | Forty kinds of keys and tokens in what the app sends are reported, or hidden with `leak_mode="mask"`, also when a key arrives in two pieces |
| **Made-up keys** | With `canary="a secret of yours"`, `/.env` is answered with an invented file. Whoever sends its key back is a thief, and is blocked |

One refused request blocks nobody, unless it asks for a secret file. Requests that a page or a message could have made a visitor's browser
send (a picture at `/.env` in a comment, a link in a chat) are refused but do not count against the visitor until there are very many, and so do requests from
search engines. Private addresses are never blocked, and neither are the ones in `addresses`.

If the guard itself fails, the request goes to your app: it must never be the reason your site is down.

## Options

| Python | Node.js / proxy | |
| --- | --- | --- |
| `mode="observe"` | `mode: "observe"`, `--observe` | Report, refuse nothing |
| `proxies=1` | `proxies: 1`, `--proxies 1` | How many proxies of your own (nginx, a load balancer, Cloudflare) stand in front. **Set this when there is one.** With 0 behind a proxy with a private address, nobody can be blocked. With 0 behind one with a public address (Cloudflare), a visitor is blocked by that address together with the last one in `X-Forwarded-For`, so that one visitor cannot lock out all the others, but somebody who reaches your server directly can write a new header each time. The log says both once. With more than there are, visitors choose their own address |
| `text=["/api/chat"]` | `text: [...]`, `--text /api/chat` | Paths whose bodies are free text or code: a chat with an AI, a code editor, a CMS. Those bodies are not read at all, so two-way streams work there too |
| `allow=["/hooks/github"]` | `allow: [...]`, `--allow /hooks/github` | Paths to leave alone, with all below them |
| `addresses=["203.0.113.0/24"]` | `addresses: [...]`, `--address 203.0.113.0/24` | Addresses that are never blocked, such as your office |
| `leak_mode="mask"` | `leakMode: "mask"`, `--mask-leaks` | Hide keys in answers instead of only reporting them; `"off"` skips the search |
| `canary="..."` | `canary`, `PAH_WEBGUARD_CANARY` | Answer `/.env` with a made-up file |
| (your server's own) | `proxy(to, { requestTimeout: 300000 })`, `--request-timeout 300` | As a proxy: how long a visitor may take to send a request, five minutes unless you say otherwise. Raise it for very large uploads over slow lines |
| `unjudged="refuse"` | `unjudged: "refuse"`, `--refuse-unjudged` | Refuse bodies over 128 KB, or in an encoding that cannot be read, instead of reporting them. Set `allow` for your upload paths then |
| `store="blocks.db"` | | Python only: a file through which all workers on one machine share their blocks. Counts stay with each worker, so with four workers a scan is stopped after at most four times as many requests |
| `on_event=f` | `onEvent` | Called with everything the guard notices |

## What it does not do

- **It does not repair the app.** It makes known kinds of attacks harder. A hole in your own logic, such as another user's ID in the URL, looks like an ordinary
  request to it. [`pah appsec`](appsec.md) reads your code for those; run both.
- **It is no shield against floods.** Traffic that fills your line has to be stopped before it reaches your machine, by your provider or a CDN.
- **Code that is really code is refused** where it is not expected: about one pasted snippet in six. That is what `text` is for. Ordinary writing is refused
  about once in seven hundred paragraphs.
- **A login that answers wrong passwords with 200 and JSON** is not recognised as refused; answer with 401 or 403.
- **Brotli bodies** are read only by the Node.js engine; Python has no brotli in its standard library and reports them as unjudged.
- **Only the first 128 KB of a body** are judged, and the first 8,192 characters of a value (the beginning and the end of a longer one).

## How well it works

[`bench/webbench.py`](../bench/webbench.py) measures the guard on requests that neither we nor redme wrote: the data of the
[WAF comparison project](https://github.com/openappsec/waf-comparison-project) (attack lists, and recorded browsing of real sites). It was cut in two before the first run. Rules
were tuned on one half; the numbers are from the other.

| On the other half | Attacks refused | Ordinary browsing refused | Balanced accuracy |
| --- | --- | --- | --- |
| **First run (0.7.0): the result that counts** | 36,852 of 36,952 (99.73%) | 3,466 of 89,800 (3.86%) | 97.94% |
| After correcting one rule | 36,852 of 36,952 (99.73%) | 76 of 89,800 (0.08%) | 99.82% |
| Now, with rules for more ways to write an attack | 36,861 of 36,952 (99.75%) | 76 of 89,800 (0.08%) | 99.84% |

3,390 of the refusals in the first run came from one shop that keeps a PHP array in a cookie, which a rule took for an object. We corrected that rule after looking at the
shop's requests, so the rows below the first are no longer a test on data the rules had not seen. A new site may meet the like of it: start with `mode="observe"`.

The project publishes results for well-known firewalls on all of its data (attacks refused / browsing let through):

| | Attacks refused | Browsing let through |
| --- | --- | --- |
| open-appsec, default profile | 99.56% | 99.0% |
| F5 NGINX App Protect, strict / default | 97.9% / 91.0% | 74.6% / 97.1% |
| Azure WAF | 97.5% | 45.6% |
| ModSecurity with the OWASP Core Rule Set 4.20 | 92.3% | 81.4% |
| AWS WAF with F5 rules / with its own | 80.4% / 79.9% | 93.9% / 94.0% |
| Cloudflare, managed and OWASP rules | 63.5% | 99.94% |

Read the two tables with care. They were run by different people, ours on half of the data. Many attacks in the two halves come from the same lists, so 99.7% says that the guard knows
these kinds of attacks, not that it stops 99.7% of whatever comes.

A harder test says so plainly. The OWASP Core Rule Set has a test suite of its own, thousands of small variants, one for every branch of its rules. On the half of it that we did not work with, the guard
refused 254 of 1,033 level 1 attacks (24.6%) in the first run, and refuses 721 now (69.8%; 95% interval 66.9 to 72.6): 48 of 93 for script injection, 96 of 158 for SQL injection, 143 of 230 for
shell commands, 100 of 141 for PHP, 286 of 319 for Java, and none of the 7 that include a file from another server. It also refuses 28 of 378 look-alikes (7.4%), up from 27. A large part of the gain
comes from the names of Java classes and from the syntax of cmd.exe. The two halves of the suite test the same rules with different texts, so expect less from an attack of a kind the suite does not have.
What is no attack by itself the guard lets pass on purpose: single words, half-written calls, names of admin tools.
**So a patient attacker who tries variants will still find one that passes.** If you can run a full firewall such as ModSecurity with the Core Rule Set, do; this guard is for the many apps that have none, and it is no reason to
leave a hole in the app open.

How to repeat it: get the data of the WAF comparison project and turn it into requests (`bench/webbench.py --help` names the files), then

```
python -I bench/webbench.py --data DIR --split test --redme DIR_OF_REDME_SHIELD
```

### Next to redme Shield

[redme Shield](https://github.com/ai3inc/redme-shield) (AI3 Inc., version 6.5.1, MIT) is the closest project: also a file you add to your app, with decoy paths that
block whoever touches them. We ran its free engine on the same requests, unconnected, with its default settings.

| | agent-white-hat | redme Shield, free engine |
| --- | --- | --- |
| Attack requests refused | **36,861 of 36,952** | 0 of 36,952: it does not judge what a request says |
| Ordinary browsing refused | 3,466 of 89,800 in the first run, 76 now | **0 of 89,800** |
| Level 1 attacks of the Core Rule Set's tests refused | **721 of 1,033** (254 in the first run) | 0 of 1,033 |
| Pages a nuclei scan of 3,000 gets to ask for before it is blocked (median, worst of ten) | **5, 12** | 41, 114 |
| Time added per request, Python / Node.js (median) | 65 / 26 microseconds | **13 / 1 microseconds** |
| Passwords tried one after the other | stopped after ten | paid version |
| Keys in the app's own answers | reported or hidden | paid version |
| Runs inside | Python, Node.js, Bun, Deno; other languages through the proxy | **Node.js, Python, Go, PHP and Ruby** |
| Verified search engines by published address ranges | not yet | **yes** |
| Blocks shared between servers, a dashboard | no | paid version |
| Skills, MCP servers, packages and commands of AI agents | the rest of agent-white-hat | not its subject |

**A correction.** Until 24 December 2026 this page and the README gave 14 and 89 for redme's scan row, 18 to 21 microseconds, and the version 6.5.0. Those were measured on a commit of
redme from before that release, and the version was named wrongly. The numbers above are from the release 6.5.1. `bench/webbench.py` now writes down which version it measured. Both guards also look faster than on the first day (ours went from 94 to
65 microseconds, redme from 21 to 13), so that is the computer, not the code: compare times within one run only.

So redme is faster and refuses no visitor, because it looks only at who touches a decoy; an attacker who goes straight for a real form is not its concern. Ours reads the request, costs a little more
time, and now and then refuses something honest. They do not exclude each other.

## How the two engines stay the same

The rules are written once, in [`scripts/build_webguard.py`](../scripts/build_webguard.py), which writes `pah/data/webguard.json` and `web/webguard.json`. It also takes each
pattern apart into its alternatives and notes the words each one needs, so that almost every pattern can be skipped for almost every value.
[`tests/webguard_vectors.json`](../tests/webguard_vectors.json) holds 1,531 requests and 46 courses of events with the answers both engines must give, and the
tests run both. On top of that both engines judged all 239,412 requests of the benchmark (both halves), without one different answer.
