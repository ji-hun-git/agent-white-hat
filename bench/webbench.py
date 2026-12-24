"""pah.webguard next to redme-shield, on requests that neither project wrote.

  waf      the public data of the WAF comparison project (github.com/openappsec/waf-comparison-project, Apache-2.0): 73,924
           attack requests and recorded browsing of real sites. Attacks are split by payload and browsing by site into a
           half that rules may be tuned on and a half that is only measured.
  crs      the regression tests of the OWASP Core Rule Set (Apache-2.0): requests its rules must catch, and look-alikes.
           Cut in halves by test id too, but only after about a hundred misses of the whole suite had been read
  scan     every request path in the nuclei scanner's templates (MIT), in random order from one address, against an app that
           has none of them: how many requests reach the app before the address is blocked, and how many in all. Not held
           out: the counting of missing pages was written with these paths at hand

redme-shield runs from a source checkout (--redme DIR), unconnected, with its default settings; the network is switched off
in the process, so nothing can leave the machine. The data is prepared outside the repository (docs/webguard.md says how).

    python -I bench/webbench.py --data DIR --redme DIR --split tune
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import hashlib
import json
import os
import random
import re
import shutil
import statistics
import subprocess
import sys
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bench"))


# What the first digits of a Core Rule Set rule say it is about.
FAMILIES = {"930": "lfi", "931": "rfi", "932": "rce", "933": "php", "934": "generic", "941": "xss", "942": "sqli", "944": "java"}


def half(key: str) -> str:
    return "test" if hashlib.sha256(("pah-web|" + key).encode("utf-8", "replace")).digest()[0] & 1 else "tune"


class Ours:
    name = "agent-white-hat"

    def __init__(self, _path: str = ""):
        from pah import webguard

        self.web, self.events = webguard, []
        self.guard = webguard.Guard(on_event=self.events.append)

    def refuses(self, r: dict, _address: str) -> str | None:
        path, _, query = r["url"].partition("?")
        headers = {k.lower(): str(v) for k, v in r["headers"].items()}
        body = (r.get("data") or "").encode("utf-8", "replace")
        return self.guard.judge(self.web.Request(r["method"], path, query, headers, "", body))

    def middleware(self, app):
        return self.web.ASGI(app, on_event=lambda e: None)


class Redme:
    name = "redme-shield, open source"

    @classmethod
    def version(cls, path: str) -> str:
        """The release a checkout says it is. It is written into the result: an unreleased commit answers differently from the release after it."""
        said = re.search(r'(?m)^SDK_VERSION = "([\w.-]{1,30})"', (Path(path) / "python" / "redmeshield.py").read_text(encoding="utf-8"))
        return said.group(1) if said else "unknown"

    def __init__(self, path: str):
        import socket
        import urllib.request

        for key in [k for k in os.environ if k.startswith("REDME_SHIELD")]:
            del os.environ[key]
        os.environ["REDME_SHIELD_SEED"] = "a fixed seed for the benchmark, 32+ characters"  # silences a warning per process
        sys.path.insert(0, str(Path(path) / "python"))
        import logging

        logging.disable(logging.CRITICAL)
        import redmeshield

        def refuse(*_a, **_k):
            raise OSError("the network is off in this benchmark")

        socket.gethostbyaddr = socket.getaddrinfo = socket.create_connection = urllib.request.OpenerDirector.open = refuse
        self.lib = redmeshield
        self.shield = redmeshield.Shield()

    def refuses(self, r: dict, address: str) -> str | None:
        path, _, query = r["url"].partition("?")
        headers = {k.lower(): str(v) for k, v in r["headers"].items()}
        return "refused" if self.shield.decide_request(r["method"], unquote(path), query, headers.get("host", "app.example"), address, headers) else None

    def middleware(self, app):
        return self.lib.ShieldMiddleware(app)


ENGINES = {"ours": Ours, "redme": Redme}


def _judge(job: tuple[str, str, list[dict]]) -> list[str | None]:
    engine, path, rows = job
    e, out = ENGINES[engine](path), []
    for n, r in enumerate(rows):  # every request from an address of its own, so no block carries over
        out.append(e.refuses(r, f"{20 + n % 80}.{(n >> 8) % 250}.{(n >> 16) % 250}.{1 + n % 250}"))
    return out


def judged(pool, engine: str, path: str, rows: list[dict]) -> list[str | None]:
    size = 2000
    parts = pool.map(_judge, [(engine, path, rows[i:i + size]) for i in range(0, len(rows), size)])
    return [v for part in parts for v in part]


def attacks(data: Path, split: str) -> list[dict]:
    out = []
    with zipfile.ZipFile(data / "malicious.bin") as z:
        for name in z.namelist():
            for r in json.loads(z.read(name)):
                payload = unquote((r["data"] or r["url"]).partition("p=")[2])
                if split == "all" or half(payload) == split:
                    out.append(dict(r, kind=Path(name).stem))
    return out


def browsing(data: Path, split: str) -> list[dict]:
    out = []
    with zipfile.ZipFile(data / f"legit-{split}.zip") as z:
        for name in z.namelist():
            out += [dict(r, kind=Path(name).stem) for r in json.loads(z.read(name))]
    return out


async def _scan(middleware_of, paths: list[dict], address: str) -> tuple[int, int]:
    """(requests the app saw before the first ten refusals in a row, requests the app saw in all)."""
    reached = 0
    first = None

    async def app(scope, receive, send):
        nonlocal reached
        reached += 1
        await send({"type": "http.response.start", "status": 200 if scope["path"] == "/" else 404, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"x"})

    mw = middleware_of(app)
    run, before = 0, 0
    agent = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    for r in paths:
        path, _, query = r["url"].partition("?")
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": r["method"], "scheme": "https", "path": unquote(path),
                 "raw_path": path.encode("utf-8", "replace"), "query_string": query.encode("utf-8", "replace"), "root_path": "",
                 "headers": [(b"host", b"app.example"), (b"user-agent", agent), (b"accept", b"*/*")], "client": (address, 40000), "server": ("app.example", 443)}

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(_message):
            pass

        was = reached
        await mw(scope, receive, send)
        run = run + 1 if reached == was else 0
        if run == 10 and first is None:
            first = before + was - before
    return (first if first is not None else reached), reached


def scans(engine, path: str, items: list[dict], seeds: int) -> list[tuple[int, int]]:
    e, out = ENGINES[engine](path), []
    for seed in range(seeds):
        order = random.Random(seed).sample(items, 3000)
        out.append(asyncio.run(_scan(e.middleware, order, f"45.{seed + 10}.7.9")))
    return out


def speed(engine: str, path: str, rows: list[dict]) -> float:
    """Median microseconds the middleware adds to one browsing request, body included."""
    e = ENGINES[engine](path)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html")]})
        await send({"type": "http.response.body", "body": b"<p>ok</p>"})

    async def one(target, r, n):
        path_, _, query = r["url"].partition("?")
        body = (r.get("data") or "").encode("utf-8", "replace")
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": r["method"], "scheme": "https", "path": unquote(path_),
                 "raw_path": path_.encode("utf-8", "replace"), "query_string": query.encode("utf-8", "replace"), "root_path": "",
                 "headers": [(k.lower().encode("latin-1", "replace"), str(v).encode("latin-1", "replace")) for k, v in r["headers"].items()],
                 "client": (f"45.1.{1 + n % 250}.3", 4000), "server": ("a", 443)}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(_m):
            pass

        started = time.perf_counter_ns()
        await target(scope, receive, send)
        return (time.perf_counter_ns() - started) / 1000

    async def main():
        mw, costs = e.middleware(app), []
        for n, r in enumerate(rows):  # warm up: 250 visitors
            await one(mw, r, n)
        for n, r in enumerate(rows):
            costs.append(await one(mw, r, n) - await one(app, r, 0))
        return costs

    costs = sorted(asyncio.run(main()))
    return round(statistics.median(costs), 1), round(costs[int(len(costs) * .99)], 1)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--redme", default="")
    ap.add_argument("--split", choices=("tune", "test"), default="tune")
    ap.add_argument("--only", choices=("waf", "crs", "scan", "speed"), nargs="*")
    ap.add_argument("--attacks", type=int, default=0, help="a random sample of the attacks (0: all)")
    ap.add_argument("--misses", type=int, default=0, help="print this many missed attacks and refused browsing requests per kind (tune only)")
    ap.add_argument("--name")
    args = ap.parse_args()
    from stats import exact_ci

    parts, engines = args.only or ["waf", "crs", "scan", "speed"], ["ours"] + (["redme"] if args.redme else [])
    started, result = time.monotonic(), {"split": args.split, "date": time.strftime("%Y-%m-%d")}
    if args.redme:
        result["redme_version"] = Redme.version(args.redme)
        Redme.name = f"redme-shield {result['redme_version']}, open source"

    def line(name, what, hit, n):
        lo, hi = exact_ci(hit, n)
        print(f"  {name:34} {what:22} {hit:6}/{n:<6} {100 * hit / max(n, 1):6.2f}%  [{100 * lo:.2f}, {100 * hi:.2f}]")
        return {"hit": hit, "n": n, "ci": [round(lo, 5), round(hi, 5)]}

    with ProcessPoolExecutor(max_workers=8) as pool:
        if "waf" in parts:
            bad, good = attacks(args.data, args.split), browsing(args.data, args.split)
            if args.attacks:
                bad = random.Random(5).sample(bad, min(args.attacks, len(bad)))
            print(f"WAF comparison data, {args.split} half: {len(bad)} attacks, {len(good)} browsing requests")
            for engine in engines:
                a, b = judged(pool, engine, args.redme, bad), judged(pool, engine, args.redme, good)
                name = ENGINES[engine].name
                row = {"attacks": line(name, "attacks refused", sum(map(bool, a)), len(a)), "browsing": line(name, "browsing refused", sum(map(bool, b)), len(b))}
                kinds = collections.Counter(r["kind"] for r in bad)
                caught = collections.Counter(r["kind"] for r, v in zip(bad, a, strict=True) if v)
                print("     " + "  ".join(f"{k} {100 * caught[k] / n:.1f}%" for k, n in sorted(kinds.items())))
                row["kinds"] = {k: [caught[k], n] for k, n in kinds.items()}
                tpr, tnr = row["attacks"]["hit"] / len(a), 1 - row["browsing"]["hit"] / len(b)
                row["balanced"] = round((tpr + tnr) / 2, 5)
                print(f"     balanced accuracy {100 * row['balanced']:.2f}%   sites with a refusal: {len({r['kind'] for r, v in zip(good, b, strict=True) if v})}")
                result.setdefault("waf", {})[engine] = row
                if args.misses and engine == "ours" and args.split == "tune":
                    show = random.Random(3)
                    for kind in sorted(kinds):
                        missed = [r for r, v in zip(bad, a, strict=True) if not v and r["kind"] == kind]
                        for r in show.sample(missed, min(args.misses, len(missed))):
                            print("   MISS", kind, ascii(unquote((r["data"] or r["url"]).partition("p=")[2]))[:230])
                    print("   FALSE by rule:", collections.Counter(v for v in b if v).most_common())
                    flagged = [(r, v) for r, v in zip(good, b, strict=True) if v]
                    json.dump([(v, r) for r, v in flagged], open(args.data / "false.json", "w"))
        if "crs" in parts:
            rows = [r for r in json.loads((args.data / "crs.json").read_text()) if half(r["id"]) == args.split]
            print(f"OWASP CRS regression tests, {args.split} half: {sum(r['malicious'] for r in rows)} attacks, {sum(not r['malicious'] for r in rows)} look-alikes")
            for engine in engines:
                v = judged(pool, engine, args.redme, rows)
                first = [x for r, x in zip(rows, v, strict=True) if r["malicious"] and r["level"] == 1]
                fine = [x for r, x in zip(rows, v, strict=True) if not r["malicious"]]
                result.setdefault("crs", {})[engine] = {"attacks": line(ENGINES[engine].name, "level 1 refused", sum(map(bool, first)), len(first)),
                                                        "lookalikes": line(ENGINES[engine].name, "look-alikes refused", sum(map(bool, fine)), len(fine))}
                kinds: dict[str, list[int]] = {}
                for r, x in zip(rows, v, strict=True):
                    if r["malicious"] and r["level"] == 1:
                        n = kinds.setdefault(FAMILIES.get(re.sub(r"\D", "", str(r["id"]))[:3], "other"), [0, 0])
                        n[0], n[1] = n[0] + bool(x), n[1] + 1
                result["crs"][engine]["kinds"] = kinds
                print("     " + "  ".join(f"{k} {a} of {n}" for k, (a, n) in sorted(kinds.items())))
        if "scan" in parts:
            items = json.loads((args.data / "nuclei.json").read_text())
            print(f"nuclei: scans of 3,000 requests drawn from {len(items)}, one address, 10 scans")
            for engine in engines:
                got = pool.submit(scans, engine, args.redme, items, 10).result()
                first, total = [g[0] for g in got], [g[1] for g in got]
                print(f"  {ENGINES[engine].name:34} requests before the block: median {statistics.median(first):.0f}, worst {max(first)}; reached the app in all: median {statistics.median(total):.0f}")
                result.setdefault("scan", {})[engine] = {"before_block": first, "reached": total}
    if "speed" in parts:
        rows = random.Random(9).sample(browsing(args.data, args.split), 3000)
        for engine in engines:
            with ProcessPoolExecutor(max_workers=1) as alone:
                p50, p99 = alone.submit(speed, engine, args.redme, rows).result()
            print(f"  {ENGINES[engine].name:34} adds {p50} us per browsing request (median), {p99} us (99th percentile)")
            result.setdefault("speed_us", {})[engine] = {"p50": p50, "p99": p99}
        if node := shutil.which("node"):
            asked = args.data / "speed.json"
            asked.write_text(json.dumps([{k: r[k] for k in ("method", "url", "headers", "data")} for r in rows]))
            for engine in engines:
                module = ROOT / "web" / "pah-webguard.mjs" if engine == "ours" else Path(args.redme) / "node" / "redme-shield.mjs"
                took = json.loads(subprocess.run([node, str(ROOT / "bench" / "webbench.mjs"), engine, str(module), str(asked)], capture_output=True, text=True, check=True).stdout)
                print(f"  {ENGINES[engine].name:34} decides in {took['p50']} us in Node.js (median), {took['p99']} us (99th percentile)")
                result.setdefault("speed_node_us", {})[engine] = took
    print(f"{time.monotonic() - started:.0f} s")
    if args.name:
        out = ROOT / "bench" / "results" / f"{args.name}-webbench.json"
        out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(out.relative_to(ROOT).as_posix())


if __name__ == "__main__":
    main()
