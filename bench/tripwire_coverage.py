#!/usr/bin/env python3
"""Would a decoy credential be read? What published stealers name, set against where decoys would sit.

    python bench/tripwire_coverage.py [--name NAME] [--unchecked]   # bench/results/<NAME>-tripwire-coverage.json

The question, asked before anything is built (docs/proposal-tripwires.ko.md, stage 0): of the credential stealers
whose targets have been published, how many would read at least one decoy?

- The corpus (bench/fixtures/stealer-targets.json) holds one entry per piece of stealing code, and per entry the
  targets a public analysis shows, each in the form the code uses: one exact file, a whole folder, a pattern, a
  search of the disk by name, a secret scanner, the whole environment, named variables, a command, a folder that is
  only listed. A value may name several places, with commas between them. Every target
  carries the page it was read on and a verbatim excerpt; only targets whose excerpt was found on that page count
  (`checked`), unless --unchecked is given.
- The decoys (bench/fixtures/tripwire-decoys.json) were fixed before the corpus was collected.
- A target reads a decoy by the rules in `reads` below and by nothing else: no judgement per entry.
- An entry is `read` under a policy when one of its targets reads one of the policy's decoys. It is `open` when none
  does but the entry has a target whose form the analysis does not show, a search whose start it does not state, a
  search handed to an AI agent, or a folder holding a decoy that the analysis names without saying every file in it
  is taken: such an entry might or might not read a decoy. Otherwise it is `not read`. Rates are given for `read`
  alone, and the `open` entries are counted beside it; `named` is the count when a folder that is only named is
  taken to be read whole.
- The main group is the entries that take developer credentials on a developer's machine: packages, an AI agent's
  own tool calls, and programs run on a workstation. CI jobs, servers and auditing tools are counted apart.

This is a count over published analyses, not a random sample of malware: analyses are written about the campaigns
that drew attention, and a list in an article can be shorter than the list in the code. The exact interval beside
each rate (bench/stats.py) covers the luck of the draw and nothing else.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from stats import rate  # noqa: E402

CORPUS = HERE / "fixtures" / "stealer-targets.json"
DECOYS = HERE / "fixtures" / "tripwire-decoys.json"
RESULTS = HERE / "results"

FILE_KINDS = ("file", "dir", "glob", "walk", "scanner")
ENV_KINDS = ("env-all", "env-name")
OPEN_KINDS = ("unspecified", "agent-prompt")  # the form is not shown, or a model decides where to look
# Kinds that read no decoy by rule: command, cloud-metadata, store, list (a folder's names are shown, no file is opened)
# and in-process (the host program hands the value over).
SWEEPS = ("dir", "glob", "walk", "scanner")
MACHINE = ("package", "agent", "workstation")  # venues where a developer's own machine is the place

_HOME = re.compile(r"^(?:\$\{?home\}?|\$env:userprofile|%userprofile%|%homepath%|/root|/(?:home|users)/[^/]+|[a-z]:/users/[^/]+"
                   r"|os\.homedir\(\)|path\.home\(\))(?=/|$)")  # /home/* is every user's home folder, this one's among them
_ABOVE_HOME = ("", "/", "/home", "/users", "c:", "c:/users", "*", "/*")


def norm(path: str) -> str:
    """One spelling per place: forward slashes, lower case, the home folder as ~, no slash at the end."""
    p = path.strip().strip("`'\"").replace("\\", "/").lower()
    p = re.sub(r"/{2,}", "/", p)
    p = _HOME.sub("~", p)
    return p if p in ("/", "~") else p.rstrip("/")


def under(path: str, root: str) -> bool:
    """A decoy in the home folder lies under `root`: the root is the home folder, a folder in it, or one above it."""
    root = norm(root)
    return root in _ABOVE_HOME or root == "~" or path == root or path.startswith(root + "/")


_UNSTATED = re.compile(r"^(?:not stated|not given|unknown|<[^>]*>)?$")
_WHOLE = re.compile(r"\b(?:all roots|(?:whole|entire) (?:file ?system|disk)|(?:target )?file ?system|home (?:folders?|director(?:y|ies))|every home)\b")


def reaches(path: str, roots: str):
    """Does a search that starts from `roots` (one or several, as the analysis words them) come by this path?
    None when the analysis does not say where the search starts."""
    pieces = [x.strip() for x in re.split(r"[,()]", roots) if x.strip()]
    if all(_UNSTATED.match(x.lower()) for x in pieces):
        return None
    return any(bool(_WHOLE.search(x.lower())) or under(path, x) for x in pieces)


def glob_hit(path: str, pattern: str) -> bool:
    """`*` and `?` stay inside one folder name, `**` crosses folders."""
    parts, pats = path.split("/"), norm(pattern).split("/")

    def go(i: int, j: int) -> bool:
        if j == len(pats):
            return i == len(parts)
        if pats[j] == "**":
            return any(go(k, j + 1) for k in range(i, len(parts) + 1))
        return i < len(parts) and fnmatch.fnmatchcase(parts[i], pats[j]) and go(i + 1, j + 1)

    return go(0, 0)


def name_hit(path: str, name: str) -> bool:
    """A search by name finds the decoy: its own name fits, a folder it lies in fits, or the end of its path fits."""
    name = norm(name)
    if not name:
        return False
    parts = path.split("/")
    if "/" in name:
        tail = name.split("/")
        return any(all(fnmatch.fnmatchcase(a, b) for a, b in zip(parts[i:i + len(tail)], tail, strict=True))
                   for i in range(len(parts) - len(tail) + 1))
    return any(fnmatch.fnmatchcase(part, name) for part in parts[1:])


def places(value: str) -> list[str]:
    """`~/.npmrc, .npmrc, ~/.yarnrc (and others)` as its three places: commas part them, a remark in brackets is dropped."""
    out = []
    for piece in re.sub(r"\([^()]*\)", "", value).split(","):
        piece = re.sub(r"^\s*(?:and|or|also)\s+", "", piece).strip()
        if piece:
            out.append(piece)
    return out


def fields(value: str) -> dict:
    """`root=~; names=.env,*.pem` as {"root": "~", "names": [".env", "*.pem"]}."""
    out = {}
    for piece in value.split(";"):
        key, _, rest = piece.partition("=")
        if _:
            out[key.strip().lower()] = rest.strip()
    out["names"] = [n.strip() for n in out.get("names", "").split(",") if n.strip()]
    return out


def reads(target: dict, decoy: dict, named: bool = False) -> bool:
    """The whole rule: does this target, as the analysis shows it, read this decoy?
    A folder reads what lies in it when the analysis says the whole folder is taken (`whole`); with `named`, also
    when the folder is only named."""
    kind, value = target["kind"], target.get("value", "")
    if "env" in decoy:
        if kind == "env-all":
            return True
        if kind == "env-name":
            return any(fnmatch.fnmatchcase(decoy["env"].lower(), n.lower()) for n in places(value))
        return False
    path = norm(decoy["file"])
    if kind in ("file", "glob"):
        return any(glob_hit(path, v) if any(c in v for c in "*?") else path == norm(v) for v in places(value))
    if kind == "dir":
        if not (target.get("whole") or named):
            return False
        flat = "top level" in target.get("note", "").lower() or "not recursive" in target.get("note", "").lower()
        return any(path.rsplit("/", 1)[0] == norm(v) if flat else norm(v) != path and under(path, v) for v in places(value))
    if kind == "walk":
        f = fields(value)
        return bool(reaches(path, f.get("root", ""))) and any(name_hit(path, n) for n in f["names"])
    if kind == "scanner":
        return bool(reaches(path, fields(value).get("root", "")))
    return False


def is_open(target: dict) -> bool:
    """The analysis does not show the form, a model decides where to look, or a search has no stated start."""
    return target["kind"] in OPEN_KINDS or target["kind"] in ("walk", "scanner") and reaches("~", fields(target.get("value", "")).get("root", "")) is None


def counted(entry: dict, unchecked: bool) -> list[dict]:
    return [t for t in entry.get("targets", []) if unchecked or t.get("checked")]


def label(decoy: dict) -> str:
    return decoy.get("file") or decoy["env"]


def judge(entry: dict, decoys: list[dict], unchecked: bool = False, named: bool = False) -> tuple[str, list[str]]:
    """("read" | "open" | "not read", the decoys it reads)."""
    targets = counted(entry, unchecked)
    hit = sorted({label(d) for d in decoys for t in targets if reads(t, d, named)})
    if hit:
        return "read", hit
    maybe = any(is_open(t) for t in targets) or any(reads(t, d, True) for t in targets if t["kind"] == "dir" for d in decoys)
    return ("open" if maybe else "not read"), []


def half(entry: dict) -> str:
    """A fixed coin per entry, from its id alone."""
    return "design" if int(hashlib.sha256(entry["id"].encode()).hexdigest(), 16) % 2 == 0 else "test"


def greedy(entries: list[dict], decoys: list[dict], unchecked: bool) -> list[tuple[str, int]]:
    """Decoys in the order that adds the most entries read, with the running count."""
    by = {label(d): {e["id"] for e in entries if judge(e, [d], unchecked)[0] == "read"} for d in decoys}
    covered, order = set(), []
    while by:
        best = max(by, key=lambda k: len(by[k] - covered))  # the first in the file's order on a tie
        if not by[best] - covered:
            break
        covered |= by.pop(best)
        order.append((best, len(covered)))
    return order


def shape(entry: dict, unchecked: bool) -> dict:
    """How this entry names what it takes."""
    targets = counted(entry, unchecked)
    kinds = {t["kind"] for t in targets}
    return {"exact_files": "file" in kinds, "sweeps": bool(kinds & set(SWEEPS)), "whole_folders": any(t.get("whole") for t in targets),
            "whole_environment": "env-all" in kinds, "named_variables": "env-name" in kinds, "commands": "command" in kinds,
            "stores": "store" in kinds, "agent_prompt": "agent-prompt" in kinds, "form_not_shown": "unspecified" in kinds,
            "lists_a_folder": "list" in kinds,
            "exact_files_only": "file" in kinds and not kinds & set(SWEEPS) and not any(is_open(t) for t in targets)}


def one_per_family(entries: list[dict], unchecked: bool) -> list[dict]:
    """Of the entries that analyses call the same code, the one with the most targets (the first by id on a tie)."""
    best = {}
    for e in sorted(entries, key=lambda e: e["id"]):
        family = e.get("family") or e["id"]
        if family not in best or len(counted(e, unchecked)) > len(counted(best[family], unchecked)):
            best[family] = e
    return list(best.values())


def groups_of(corpus: list[dict], unchecked: bool) -> dict:
    dev = [e for e in corpus if e.get("dev_credentials")]
    on = [e for e in dev if e.get("venue") in MACHINE]
    groups = {"all entries": corpus, "takes developer credentials": dev, "on a developer's machine": on}
    for venue in MACHINE:
        groups[f"- {venue}"] = [e for e in on if e["venue"] == venue]
    groups["- first seen in 2026"] = [e for e in on if str(e.get("first_seen") or "").startswith("2026")]
    groups["- one entry per family"] = one_per_family(on, unchecked)
    for venue in ("ci", "server", "tool"):
        groups[venue] = [e for e in dev if e.get("venue") == venue]
    return groups


def most_named(entries: list[dict], decoys: list[dict], unchecked: bool, top: int = 30) -> list[dict]:
    """The exact files most entries name, and whether a decoy fixed beforehand sits there."""
    seen = {}
    for e in entries:
        for path in {norm(v) for t in counted(e, unchecked) if t["kind"] == "file" for v in places(t.get("value", "")) if not any(c in v for c in "*?")}:
            seen[path] = seen.get(path, 0) + 1
    there = {norm(d["file"]) for d in decoys if "file" in d}
    return [{"file": path, "entries": n, "decoy_there": path in there} for path, n in sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))[:top]]


def measure(corpus: list[dict], spec: dict, unchecked: bool = False) -> dict:
    by_set = {}
    for d in spec["decoys"]:
        by_set.setdefault(d["set"], []).append(d)
    policies = {name: [d for s in sets for d in by_set.get(s, [])] for name, sets in spec["policies"].items()}
    groups = groups_of(corpus, unchecked)
    main = groups["on a developer's machine"]
    out = {"entries": len(corpus), "targets": sum(len(e.get("targets", [])) for e in corpus),
           "targets_counted": sum(len(counted(e, unchecked)) for e in corpus), "coverage": {}, "per_entry": [], "shapes": {}, "behaviors": {}}
    for policy, decoys in policies.items():
        out["coverage"][policy] = {}
        for group, entries in groups.items():
            verdicts = [judge(e, decoys, unchecked)[0] for e in entries]
            out["coverage"][policy][group] = {**rate(verdicts.count("read"), len(entries)), "open": verdicts.count("open"),
                                              "named": sum(judge(e, decoys, unchecked, named=True)[0] == "read" for e in entries)}
    for e in corpus:
        row = {"id": e["id"], "venue": e.get("venue"), "family": e.get("family"), "first_seen": e.get("first_seen"),
               "dev_credentials": bool(e.get("dev_credentials")), "half": half(e)}
        for policy, decoys in policies.items():
            row[policy], row[policy + " reads"] = judge(e, decoys, unchecked)
        out["per_entry"].append(row)
    shapes = [shape(e, unchecked) for e in main]
    for key in shapes[0] if shapes else ():
        out["shapes"][key] = rate(sum(s[key] for s in shapes), len(main))
    for key in ("validates_tokens", "wipes_or_destroys", "uses_ai_cli_or_agent"):
        stated = [e for e in main if (e.get("behaviors") or {}).get(key) is not None]
        out["behaviors"][key] = {"yes": sum(bool(e["behaviors"][key]) for e in stated), "stated": len(stated), "of": len(main)}
    encodings = {}
    for e in main:
        enc = (e.get("behaviors") or {}).get("encoding_before_sending") or "unknown"
        encodings[enc] = encodings.get(enc, 0) + 1
    out["behaviors"]["encoding_before_sending"] = encodings
    variables = {d["env"] for d in spec["decoys"] if "env" in d}
    out["file_or_variable"] = {}  # a read of a file can be seen when it happens; a variable is only seen when its value is used or sent
    for policy, decoys in policies.items():
        took = [set(judge(e, decoys, unchecked)[1]) for e in main]
        out["file_or_variable"][policy] = {"a_file": sum(bool(t - variables) for t in took), "a_variable": sum(bool(t & variables) for t in took),
                                           "variables_only": sum(bool(t) and not t - variables for t in took), "of": len(main)}
    out["per_decoy"] = [{"decoy": label(d), "set": d["set"], "entries": sum(judge(e, [d], unchecked)[0] == "read" for e in main)} for d in spec["decoys"]]
    out["most_named"] = most_named(main, spec["decoys"], unchecked)
    free = policies.get("non-colliding", [])
    out["order_non_colliding"] = greedy(main, free, unchecked)
    out["order_everything"] = greedy(main, spec["decoys"], unchecked)
    design, test = [e for e in main if half(e) == "design"], [e for e in main if half(e) == "test"]
    picked = [name for name, _ in greedy(design, free, unchecked)]
    chosen = [d for d in free if label(d) in picked]
    out["split"] = {"design": len(design), "test": len(test), "picked_on_design": picked,
                    "design_rate": rate(sum(judge(e, chosen, unchecked)[0] == "read" for e in design), len(design)),
                    "test_rate": rate(sum(judge(e, chosen, unchecked)[0] == "read" for e in test), len(test))}
    return out


def show(r: dict) -> None:
    def pct(x):
        return "  n/a " if x["rate"] is None else f"{100 * x['rate']:5.1f}% ({100 * x['ci95'][0]:.1f} to {100 * x['ci95'][1]:.1f})"

    print(f"{r['entries']} entries, {r['targets_counted']} of {r['targets']} targets counted\n")
    for policy, groups in r["coverage"].items():
        print(policy)
        for group, x in groups.items():
            print(f"  {group:28} {x['k']:3}/{x['n']:<3} {pct(x):24} open {x['open']:2}   named {x['named']}")
    print("\nhow the entries on a developer's machine name what they take")
    for key, x in r["shapes"].items():
        print(f"  {key:28} {x['k']:3}/{x['n']:<3} {pct(x)}")
    print("\nbehaviors (yes / entries whose analysis states it / all)")
    for key, x in r["behaviors"].items():
        print(f"  {key:28} {x}")
    print("\nwhat is read, on a developer's machine: a file decoy / a variable decoy / variables only")
    for policy, x in r["file_or_variable"].items():
        print(f"  {policy:32} {x['a_file']:3} / {x['a_variable']:3} / {x['variables_only']:3}   of {x['of']}")
    print("\nentries that read each decoy (on a developer's machine)")
    for x in r["per_decoy"]:
        print(f"  {x['entries']:3}  {x['set']:15} {x['decoy']}")
    print("\nthe exact files most entries name (* a decoy fixed beforehand sits there)")
    for x in r["most_named"]:
        print(f"  {x['entries']:3} {'*' if x['decoy_there'] else ' '} {x['file']}")
    for key, title in (("order_non_colliding", "non-colliding decoys"), ("order_everything", "all decoys")):
        print(f"\n{title} in the order that adds most")
        for name, total in r[key]:
            print(f"  {total:3}  {name}")
    s = r["split"]
    print(f"\npicked on one half ({s['design']}), counted on the other ({s['test']}): design {pct(s['design_rate'])}, test {pct(s['test_rate'])}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--name", default=time.strftime("%Y-%m-%d"))
    ap.add_argument("--corpus", default=str(CORPUS))
    ap.add_argument("--unchecked", action="store_true", help="count targets whose excerpt was not found on its page as well")
    args = ap.parse_args(argv)
    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    spec = json.loads(DECOYS.read_text(encoding="utf-8"))
    result = {"name": args.name, "date": time.strftime("%Y-%m-%d"), "corpus": Path(args.corpus).name, "decoys_fixed": spec["fixed"],
              "unchecked_counted": args.unchecked, **measure(corpus["entries"] if isinstance(corpus, dict) else corpus, spec, args.unchecked)}
    show(result)
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"{args.name}-tripwire-coverage.json"
    out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n{out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
