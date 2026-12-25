#!/usr/bin/env python3
"""Would real malicious packages read a decoy credential? A held-out check of bench/tripwire_coverage.py.

    python bench/tripwire_heldout.py plan     # fix the samples and what is counted; nothing is downloaded
    python bench/tripwire_heldout.py run      # download each sample into memory, see what it names, count
    python bench/tripwire_heldout.py audit    # print the lines behind a seeded random few verdicts, to check by eye

bench/tripwire_coverage.py counted what published analyses say stealers take, and analyses are written about the
campaigns that drew attention. This asks a narrower question of code nobody wrote about: the malicious packages of
Datadog's dataset that bench/independent.py drew at random for the scanner's own held-out rounds.

The protocol, fixed in bench/fixtures/tripwire-heldout-plan.json before the first download:

- Samples: every package of the three earlier draws (bench/fixtures/independent-sample*.json), one file each; a
  package drawn twice counts once, with the file of the earlier draw. Each file is downloaded into memory, checked
  against its pinned digest and unpacked there (bench/independent.py). Nothing is written to disk, nothing is run.
- Decoys: the 38 of bench/fixtures/tripwire-decoys.json, unchanged, and as a candidate set of its own six files of
  AI tools: the idea came from the published corpus, so that corpus could not test it.
- The instrument is the scanner's own, written and tested before this question was asked (pah/joined.py): the paths
  a program joins from the home folder, the key folders it goes through, and whether it takes the environment whole.
  To that this file adds one thing: a decoy's own path written out (`~/.aws/credentials`, `$HOME/.npmrc`). Each text
  is read as written and with the scanner's decoding applied (pah/deobfuscate.py, pah/text.py). Documentation files
  are left out, except in agent skills, where the text is the program.
- A file decoy is `read` when the sample names its exact path. An environment decoy is `read` when the sample takes
  the environment whole, in a form other than the copy a program makes for one it starts. A sample is `open` under
  a policy when it reads none of its decoys but goes through a folder that holds one (the instrument does not follow
  the filter of a listing, so decoys under other names are never counted as read here), or when the scanner's rules
  for fetched, decoded or obfuscated code fired on it in the earlier rounds. Otherwise `not read`.
- This is coarser than the count over the published corpus and leans low: files found by searching a disk by name,
  document grabbers, variables picked by a pattern and paths joined to a folder the code does not show are not seen.
- Counted over three denominators per set: every sample that unpacked; the samples that name a key file or take the
  environment whole; and the samples on which the scanner's rules for credential stores and for secrets read and
  sent (PAH-C003, PAH-C004, PAH-C005) fired in the earlier rounds.
- Rates are given for `read` alone with exact intervals (bench/stats.py); samples whose code is the same once names
  and numbers are blanked are also counted once.
- One run, reported whatever it shows.

Results go to bench/results/<name>-tripwire-heldout.json: per sample its set, name, version, file and digest, the
verdict per policy and the decoys read. Never the files' contents, and no text taken from them.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import random
import re
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import tripwire_coverage as tc  # noqa: E402
from stats import rate  # noqa: E402

from pah import joined  # noqa: E402
from pah.deobfuscate import deobfuscate  # noqa: E402
from pah.text import decode_blobs, decode_bytes  # noqa: E402

PLAN = HERE / "fixtures" / "tripwire-heldout-plan.json"
DRAWS = ("independent-sample.json", "independent-sample-round2.json", "independent-sample-round3.json")
ROUNDS = ("2026-11-18-independent.json", "2026-11-19-independent-round2.json", "2026-11-19-independent-round3.json")
RESULTS = HERE / "results"
SEED = "agent-white-hat tripwire held-out 2026-12-24"
TAKES_RULES = ("PAH-C003", "PAH-C004", "PAH-C005")
HIDDEN_RULES = ("PAH-C001", "PAH-C002", "PAH-C012", "PAH-C023", "PAH-B002")
PACKAGES = ("npm/malicious_intent", "pypi/malicious_intent", "npm/compromised_lib", "pypi/compromised_lib")
SETS = (*PACKAGES, "ai-skills/malicious_intent", "ide_extensions/malicious_intent")
CANDIDATES = ["~/.claude/.credentials.json", "~/.claude.json", "~/.codex/auth.json", "~/.cursor/mcp.json",
              "~/.gemini/oauth_creds.json", "~/.kiro/settings/mcp.json"]

MAX_TEXT = 3_000_000  # a text file larger than this is not read
MAX_DECODE = 600_000
MAX_SECONDS = 240
DOCS = (".md", ".markdown", ".rst", ".txt", ".html", ".htm", ".map", ".lock", ".svg", ".css", ".scss", ".less", ".csv",
        ".xml", ".d.ts", ".po", ".pot", ".ipynb", ".tsv", ".log")
DOC_NAMES = re.compile(r"(?i)^(?:licen[sc]e|copying|notice|changelog|changes|authors|contributors|history|readme)(?:[.-][\w.-]*)?$")
CODE = (".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".py", ".pyw", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat",
        ".cmd", ".rb", ".php", ".pl", ".go", ".rs", ".lua", ".vbs")
HOME_SPELLED = ("~/", "$home/", "${home}/", "/root/", "%userprofile%/", "$env:userprofile/")


def spelled(text: str, path: str) -> bool:
    """Whether a text writes this path out. `text` in lower case with forward slashes. A path of several folders is
    told by itself (`.aws/credentials`); one name alone needs the home folder written before it (`~/.npmrc`)."""
    rel = path.removeprefix("~/")
    wanted = [rel] if "/" in rel else [h + rel for h in HOME_SPELLED]
    for w in wanted:
        at = text.find(w)
        while at != -1:
            end = at + len(w)
            if not re.match(r"[\w.-]", text[end:end + 1] or " ") or text[end:end + 1] == "." and not re.match(r"\w", text[end + 1:end + 2] or " "):
                return True
            at = text.find(w, end)
    return False


def seen_in(text: str, files: list[str], folders: set[str]) -> dict:
    """What one text names: which of the given files, which of the given folders it goes through, whether it takes
    the environment whole, and whether it names a key file at all. `also` is the same text as the scanner decodes it."""
    low = text.lower().replace("\\\\", "/").replace("\\", "/")
    built = {tc.norm(p) for _, p in joined.joined_paths(text)}
    through = {tc.norm(p).rstrip("*").rstrip("/") for _, p in joined.keys_read(text)}
    whole = [m.group() for m in joined._WHOLE_ENV.finditer(text)]
    return {"files": {f for f in files if f in built or spelled(low, f)}, "folders": {f for f in folders if f in through},
            "env_any": bool(whole), "env": any("copy" not in w and "assign" not in w for w in whole),
            "names_keys": joined.names_keys(text)}


def views(text: str, path: str) -> list[str]:
    """A text as written, as the scanner decodes it in place, and what it holds in base64, hex or escapes."""
    out = [text]
    if len(text) <= MAX_DECODE:
        try:
            plain = deobfuscate(text, path)
            if plain != text:
                out.append(plain)
        except (RecursionError, ValueError, re.error, MemoryError, IndexError, KeyError, OverflowError):
            pass
    try:
        out += [b["text"] for b in decode_blobs(text, limit=200, budget=2_000_000)[:100]]
    except (RecursionError, ValueError, re.error, MemoryError):
        pass
    return out


def is_doc(path: str) -> bool:
    name = posixpath.basename(path).lower()
    return name.endswith(DOCS) or bool(DOC_NAMES.match(name))


def read_sample(set_name: str, files: dict[str, bytes], wanted: list[str], folders: set[str], deadline: float | None = None) -> dict:
    """What a package names, over all its texts, and its code with names and numbers blanked, as one digest."""
    found = {"files": set(), "folders": set(), "env_any": False, "env": False, "names_keys": False}
    code = hashlib.sha256()
    read, notes = 0, set()
    for path in sorted(files):
        data = files[path]
        if is_doc(path) and not set_name.startswith("ai-skills"):
            continue
        if len(data) > MAX_TEXT:
            notes.add("a file too large to read")
            continue
        if deadline and time.monotonic() > deadline:
            notes.add("not all files read in time")
            break
        text = decode_bytes(data, path)
        if text is None:
            continue
        read += 1
        low = path.lower()
        if low.endswith(CODE) or posixpath.basename(low) in ("package.json", "setup.cfg", "pyproject.toml") or text.startswith("#!"):
            code.update(re.sub(r"[0-9a-f]{6,}|\d+", "0", re.sub(r"\s+", "", text.lower())).encode("utf-8", "replace"))
        for view in views(text, path):
            one = seen_in(view, wanted, folders)
            found["files"] |= one["files"]
            found["folders"] |= one["folders"]
            for key in ("env_any", "env", "names_keys"):
                found[key] = found[key] or one[key]
    return {**found, "texts": read, "code": code.hexdigest()[:16], "notes": sorted(notes)}


def verdict(found: dict, decoys: list[dict], hidden: bool) -> tuple[str, list[str], str]:
    """("read" | "open" | "not read", the decoys read, why it is open: "a folder" or "hidden code")."""
    read = sorted(tc.label(d) for d in decoys if ("env" in d and found["env"]) or ("file" in d and tc.norm(d["file"]) in found["files"]))
    if read:
        return "read", read, ""
    if any("file" in d and tc.norm(d["file"]).rsplit("/", 1)[0] in found["folders"] for d in decoys):
        return "open", [], "a folder"
    return ("open", [], "hidden code") if hidden else ("not read", [], "")


def spec_and_places() -> tuple[dict, list[str], set[str]]:
    """The decoys, every file whose naming is counted (the decoys that are files, and the candidates), and the folders
    that hold one."""
    spec = json.loads(tc.DECOYS.read_text(encoding="utf-8"))
    files = sorted({tc.norm(d["file"]) for d in spec["decoys"] if "file" in d} | {tc.norm(f) for f in CANDIDATES})
    return spec, files, {f.rsplit("/", 1)[0] for f in files} - {"~"}


def policies_of(spec: dict) -> dict[str, list[dict]]:
    by_set: dict[str, list[dict]] = {}
    for d in spec["decoys"]:
        by_set.setdefault(d["set"], []).append(d)
    out = {name: [d for s in sets for d in by_set.get(s, [])] for name, sets in spec["policies"].items()}
    out.update({"only " + s: ds for s, ds in by_set.items()})
    out["candidate: ai tools"] = [{"set": "candidate", "file": f} for f in CANDIDATES]
    return out


def row_of(sample: dict, found: dict, spec: dict) -> dict:
    """What is kept of one sample: verdicts and counts, and of the paths only the decoys and candidates themselves."""
    hidden = bool(sample.get("scanner_said_hidden"))
    row = {"takes": bool(found["names_keys"] or found["env"] or found["files"] or found["folders"]), "env_any": found["env_any"],
           "env": found["env"], "texts": found["texts"], "code": found["code"], "read_notes": found["notes"],
           "names": sorted(found["files"]), "goes_through": sorted(found["folders"]), "verdicts": {}}
    for name, decoys in policies_of(spec).items():
        v, read, why = verdict(found, decoys, hidden)
        row["verdicts"][name] = {"verdict": v, **({"reads": read} if read else {}), **({"open": why} if why else {})}
    return row


def _start_worker() -> None:
    import independent
    independent.UA["User-Agent"] = "python-bench"


def _work(sample: dict) -> dict:
    """One sample, in a worker process: download, check, unpack and read."""
    import tarfile
    import urllib.error
    import zipfile

    import independent
    try:
        files, notes = independent.package_files(sample, independent._download(sample))
    except (urllib.error.URLError, TimeoutError, ConnectionError, zipfile.BadZipFile, tarfile.TarError, RuntimeError,
            NotImplementedError, ValueError, EOFError, OSError) as err:
        return {**sample, "error": type(err).__name__}
    spec, wanted, folders = spec_and_places()
    started = time.monotonic()
    found = read_sample(sample["set"], files, wanted, folders, started + MAX_SECONDS)
    return {**sample, "files": len(files), "notes": notes, "seconds": round(time.monotonic() - started, 2), **row_of(sample, found, spec)}


# ------------------------------------------------------------------------------------------------- plan, run, count


def _sha() -> str:
    return hashlib.sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def cmd_plan(args) -> int:
    seen: dict[tuple[str, str], dict] = {}
    for name in DRAWS:
        for s in json.loads((HERE / "fixtures" / name).read_text(encoding="utf-8"))["malicious"]:
            seen.setdefault((s["set"], s["package"]), {**s, "draw": name})
    takes: dict[str, bool] = {}
    hidden: dict[str, bool] = {}
    for name in ROUNDS:
        for r in json.loads((RESULTS / name).read_text(encoding="utf-8"))["rows"]:
            if "error" not in r and not r["set"].endswith("/popular"):
                key = f"{r['set']}|{r['package']}"
                takes[key] = takes.get(key, False) or any(rule in r.get("rules", {}) for rule in TAKES_RULES)
                hidden[key] = hidden.get(key, False) or any(rule in r.get("rules", {}) for rule in HIDDEN_RULES)
    samples = sorted(seen.values(), key=lambda s: (SETS.index(s["set"]), s["package"]))
    for s in samples:
        s["scanner_said_takes"] = takes.get(_key(s))
        s["scanner_said_hidden"] = hidden.get(_key(s))
    spec = json.loads(tc.DECOYS.read_text(encoding="utf-8"))
    plan = {"fixed": time.strftime("%Y-%m-%d %H:%M"), "protocol": "bench/tripwire_heldout.py", "rules_sha256": _sha(),
            "draws": list(DRAWS), "rounds": list(ROUNDS), "takes_rules": list(TAKES_RULES), "hidden_rules": list(HIDDEN_RULES),
            "seed": SEED, "decoys": "bench/fixtures/tripwire-decoys.json", "decoys_fixed": spec["fixed"], "candidates": CANDIDATES,
            "candidates_from": "the AI-tool files that entries of bench/fixtures/stealer-targets.json name most often",
            "counts": {s: sum(x["set"] == s for x in samples) for s in SETS}, "samples": samples}
    args.out.write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(samples)} samples, {sum(s['bytes'] for s in samples) / 1e9:.2f} GB: {plan['counts']} -> {args.out}")
    return 0


def _key(sample: dict) -> str:
    return f"{sample['set']}|{sample['package']}"


def cmd_run(args) -> int:
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    todo_all = plan["samples"][:args.limit] if args.limit else plan["samples"]
    progress = Path(args.progress)
    done: dict[str, dict] = {}
    if progress.exists():
        for line in progress.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            done[_key(r)] = r
    todo = [s for s in todo_all if _key(s) not in done]
    print(f"{len(done)} done before, {len(todo)} to go, {args.workers} worker processes; progress in {progress}", flush=True)
    started = time.monotonic()
    with ProcessPoolExecutor(max_workers=args.workers, initializer=_start_worker) as pool, progress.open("a", encoding="utf-8") as log:
        futures = {pool.submit(_work, s): s for s in todo}
        for n, fut in enumerate(as_completed(futures), 1):
            sample = futures[fut]
            try:
                r = fut.result()
            except BrokenProcessPool:
                print("a worker process died; run again to resume", flush=True)
                break
            except Exception as err:  # a crash on one sample must not lose the others
                r = {**sample, "error": f"reading failed: {type(err).__name__}"}
            log.write(json.dumps(r) + "\n")
            log.flush()
            done[_key(r)] = r
            if n % 100 == 0 or "error" in r:
                speed = n / max(1e-9, time.monotonic() - started)
                print(f"[{len(done)}/{len(todo_all)}] {r['set']} {r['package']}: {r.get('error') or r['verdicts']['everything']['verdict']} "
                      f"({speed:.1f}/s, about {(len(todo) - n) / max(speed, 1e-9) / 60:.0f} min left)", flush=True)
    rows = [done[_key(s)] for s in todo_all if _key(s) in done]
    if len(rows) < len(todo_all):
        print(f"{len(todo_all) - len(rows)} samples not done yet; run again to resume")
        return 1
    out = {"name": args.name, "date": time.strftime("%Y-%m-%d"), "plan": args.plan.name, "plan_fixed": plan["fixed"],
           "rules_sha256": _sha(), "rules_as_planned": _sha() == plan["rules_sha256"], "trial": bool(args.limit),
           "max_seconds": MAX_SECONDS, **measure(rows), "rows": rows}
    dest = RESULTS / f"{args.name}-tripwire-heldout.json"
    dest.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    show(out)
    print(f"\n{dest}")
    return 0


GROUPS = {"packages": PACKAGES, **{s: (s,) for s in SETS}}
OVER = ("every sample", "names a key file or takes the environment", "the scanner's rules fired")


def _over(rows: list[dict], which: str) -> list[dict]:
    if which == OVER[1]:
        return [r for r in rows if r["takes"]]
    if which == OVER[2]:
        return [r for r in rows if r.get("scanner_said_takes")]
    return rows


def _once(rows: list[dict]) -> list[dict]:
    """One sample per piece of code: of those whose code is the same once names and numbers are blanked, the first."""
    seen: dict[str, dict] = {}
    for r in rows:
        seen.setdefault(r["code"], r)
    return list(seen.values())


def measure(rows: list[dict]) -> dict:
    ok = [r for r in rows if "error" not in r]
    out = {"samples": len(rows), "left_out": len(rows) - len(ok), "coverage": {}, "named": {}, "environment": {}}
    policies = list(ok[0]["verdicts"]) if ok else []
    for group, sets in GROUPS.items():
        mine = [r for r in ok if r["set"] in sets]
        out["coverage"][group] = {}
        for which in OVER:
            base = _over(mine, which)
            once = _once(base)
            out["coverage"][group][which] = {"n": len(base), "distinct_code": len(once), "policies": {}}
            for p in policies:
                vs = [r["verdicts"][p] for r in base]
                out["coverage"][group][which]["policies"][p] = {
                    **rate(sum(v["verdict"] == "read" for v in vs), len(base)), "open_folder": sum(v.get("open") == "a folder" for v in vs),
                    "open_hidden": sum(v.get("open") == "hidden code" for v in vs),
                    "once": rate(sum(r["verdicts"][p]["verdict"] == "read" for r in once), len(once))}
        counts: dict[str, int] = {}
        for r in mine:
            for f in [*r["names"], *(g + "/ (gone through)" for g in r["goes_through"])]:
                counts[f] = counts.get(f, 0) + 1
        out["named"][group] = {"of": len(mine), **dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))}
        strict = [r for r in mine if r["env"]]
        out["environment"][group] = {"of": len(mine), "whole_in_any_form": sum(r["env_any"] for r in mine), "whole_not_a_copy_for_a_child": len(strict),
                                     "and_the_scanners_rules_fired": sum(bool(r.get("scanner_said_takes")) for r in strict),
                                     "a_file_decoy_too": sum(bool(r["verdicts"]["default-vacated"].get("reads")) for r in strict),
                                     "hidden_code_by_the_scanners_rules": sum(bool(r.get("scanner_said_hidden")) for r in mine)}
    return out


def show(r: dict) -> None:
    def pct(x):
        return "   n/a" if x["rate"] is None else f"{100 * x['rate']:5.1f}% ({100 * x['ci95'][0]:.1f} to {100 * x['ci95'][1]:.1f})"

    print(f"{r['samples']} samples, {r['left_out']} left out; rules as planned: {r.get('rules_as_planned')}; trial: {r.get('trial')}\n")
    for group, by in r["coverage"].items():
        for which, x in by.items():
            print(f"{group}: {which} (n={x['n']}, distinct code {x['distinct_code']})")
            for p, c in x["policies"].items():
                print(f"  {p:34} {c['k']:4}/{c['n']:<4} {pct(c):26} open: folder {c['open_folder']:4}, hidden {c['open_hidden']:4}   once {c['once']['k']}/{c['once']['n']}")
        print(f"{group}: environment: {r['environment'][group]}")
        print(f"{group}: named: {r['named'][group]}\n")


# ------------------------------------------------------------------------------------------------- the audit

_REDACT = re.compile(r"https?://[^\s\"'`<>)]+|\b\d{1,3}(?:\.\d{1,3}){3}\b|[A-Za-z0-9+/=_-]{40,}|\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|io|ru|cn|xyz|top|site|fun|pw|cc|me|dev|app|sh|tk|ml|ga|cf|gq|info|online|store|pro|live|click|link|cloud)\b")


def cmd_audit(args) -> int:
    """Print, to the console only, the lines that made a seeded random few samples count as they did."""
    import independent
    _start_worker()
    data = json.loads((RESULTS / f"{args.name}-tripwire-heldout.json").read_text(encoding="utf-8"))
    spec, wanted, folders = spec_and_places()
    rows = sorted((r for r in data["rows"] if "error" not in r and (not args.set or r["set"] in args.set)), key=_key)
    pools = {"env": [r for r in rows if r["env"]], "file": [r for r in rows if r["names"]], "folder": [r for r in rows if r["goes_through"]],
             "env copy only": [r for r in rows if r["env_any"] and not r["env"]],
             "nothing, scanner said takes": [r for r in rows if not r["takes"] and r.get("scanner_said_takes")]}
    rng = random.Random(f"{SEED}:audit")
    for pool, members in pools.items():
        if args.pool and pool not in args.pool:
            continue
        for r in rng.sample(members, min(args.per_pool, len(members))):
            files, _ = independent.package_files(r, independent._download(r))
            print(f"\n=== [{pool}] {r['set']} {r['package']}: names {r['names']}, goes through {r['goes_through']}, env {r['env']}/{r['env_any']}, "
                  f"scanner: takes {r.get('scanner_said_takes')}, hidden {r.get('scanner_said_hidden')}; files {len(files)}")
            shown = 0
            for path in sorted(files):
                if shown >= args.lines or is_doc(path) and not r["set"].startswith("ai-skills") or len(files[path]) > MAX_TEXT:
                    continue
                text = decode_bytes(files[path], path)
                if text is None:
                    continue
                spots = [(m.start(), "env") for m in joined._WHOLE_ENV.finditer(text)] + [(at, p) for at, p in joined.joined_paths(text)] \
                    + [(at, "through " + p) for at, p in joined.keys_read(text)]
                low = text.lower().replace("\\\\", "/").replace("\\", "/")
                spots += [(low.find(f.removeprefix("~/")), f) for f in wanted if spelled(low, f) and len(low) == len(text)]
                if pool.startswith("nothing"):
                    spots += [(m.start(), "?") for m in re.finditer(r"(?i)environ|process\.env|homedir|expanduser", text)][:6]
                for at, what in sorted(set(spots))[:args.lines - shown]:
                    a, b = text.rfind("\n", 0, at) + 1, text.find("\n", at)
                    line = text[a:b if b != -1 else len(text)]
                    cut = max(0, at - a - 100)
                    print(f"    {path}:{text.count(chr(10), 0, at) + 1} [{what}] {_REDACT.sub('<..>', line[cut:cut + 240].strip())}")
                    shown += 1
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan", help="fix the samples and what is counted (nothing is downloaded)")
    p.add_argument("--out", type=Path, default=PLAN)
    p.set_defaults(fn=cmd_plan)
    r = sub.add_parser("run", help="download each sample into memory, see what it names, count")
    r.add_argument("--plan", type=Path, default=PLAN)
    r.add_argument("--name", default=time.strftime("%Y-%m-%d"))
    r.add_argument("--progress", default=str(Path(tempfile.gettempdir()) / "pah-tripwire-heldout-progress.jsonl"))
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--limit", type=int, default=0, help="only the first N samples of the plan (a trial run; not a result)")
    r.set_defaults(fn=cmd_run)
    a = sub.add_parser("audit", help="print the lines behind a seeded random few verdicts (console only)")
    a.add_argument("--name", default=time.strftime("%Y-%m-%d"))
    a.add_argument("--set", nargs="*")
    a.add_argument("--pool", nargs="*")
    a.add_argument("--per-pool", type=int, default=8)
    a.add_argument("--lines", type=int, default=8)
    a.set_defaults(fn=cmd_audit)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
