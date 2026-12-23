#!/usr/bin/env python3
"""Agent skills, scanned side by side with other scanners on corpora this project did not write.

    python bench/skillbench.py fetch --cache DIR                  # the corpora, as git objects and one JSON file
    python bench/skillbench.py run --cache DIR --split tune       # the half the rules may be tuned on
    python bench/skillbench.py run --cache DIR --split test --baseline COMMIT   # the half they may not

The protocol, fixed on 2026-12-22 before the first scan:

- MalSkillBench (arXiv 2606.07131, github.com/lxyeternal/MalSkillBench) at one commit: every folder under
  Dataset/Skills/malware and Dataset/Skills/benign that has files. It holds real malicious skills, so nothing is
  checked out: the repository is cloned bare and without file contents, the files needed are fetched into git's
  packed object store, and each skill is read from there into memory and judged with scan_files. Nothing is executed.
- _meta.json is left out: nearly every benign skill has one and no malicious skill does, so it would give the label
  away (Adversa found this leak in July 2026).
- The skills are split in two by a hash of the name before "__": the generated malicious variants of one skill, and the
  benign skill they were made from, fall on the same side. Rules may be tuned on "tune". "test" is scanned to measure,
  its misses are not looked at, and what it shows is reported.
- Caught (for a benign skill: flagged) means the verdict is block or warn; blocked is given beside it. The authors
  count another scanner's critical and high findings, which is what block means here.
- The other scanners' verdicts are the ones the benchmark's authors recorded for the same skills
  (Experiment/Results), read the way their baseline_accuracy.py reads them. They are the versions of mid-2026, not
  today's. A skill a tool gave no verdict on is left out of that tool's counts.
- OASB (github.com/opena2a-org/oasb, Apache-2.0), corpus/v2.json at one commit: the 270 malicious samples of its nine
  categories, split in two by a hash of the sample's id like the skills, and the 177 hand-written benign ones, split
  the same way. The other 3,704 benign samples were labelled by a scanner that
  takes part in the benchmark, so false alarms on them are given apart and not called errors.

Results go to bench/results/<name>-skillbench.json: names, verdicts and rule ids, never the skills' text.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import independent  # noqa: E402
from pah import __version__  # noqa: E402
from run import code_hash  # noqa: E402
from stats import exact_ci  # noqa: E402

RESULTS = HERE / "results"
MSB_URL = "https://github.com/lxyeternal/MalSkillBench.git"
MSB_COMMIT = "1a82bb22fab576bad14970aaa318a2339304e61a"
OASB_COMMIT = "b8b99ac6c63f798e9b18c8de4a86411d88341da1"
OASB_URL = "https://raw.githubusercontent.com/opena2a-org/oasb/{}/corpus/v2.json"
SKILLS = "Dataset/Skills/"
PEERS = {
    "Cisco skill-scanner, static": "skillsecurity/cisco-skill-scanner--static",
    "Cisco skill-scanner, with an LLM": "skillsecurity/cisco-skill-scanner--llm",
    "Snyk agent-scan": "skillsecurity/snyk-agent-scan",
    "Sentry skill-scanner, static": "skillsecurity/getsentry-skill-scanner--static",
    "Sentry skill-scanner, with an LLM": "skillsecurity/getsentry-skill-scanner--full",
    "skillscan-security": "skillsecurity/kurtpayne-skillscan-security",
    "GuardDog": "supplychain/guarddog",
}
FLAGGED = ("block", "warn")


def git(repo: Path, *args: str, stdin: bytes | None = None, lazy: bool = False) -> bytes:
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "" if lazy else "1", "GIT_TERMINAL_PROMPT": "0"}
    if lazy:
        env.pop("GIT_NO_LAZY_FETCH")
    return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", "-C", str(repo),
                           *args], input=stdin, capture_output=True, check=True, env=env).stdout


def listing(repo: Path) -> list[tuple[str, str]]:
    """(path, blob id) of every file at the pinned commit; names only, nothing is fetched."""
    out = []
    for entry in git(repo, "ls-tree", "-r", "-z", MSB_COMMIT).split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            out.append((path.decode("utf-8", "replace"), meta.split()[2].decode()))
    return out


def cmd_fetch(args) -> int:
    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)
    repo = cache / "msb.git"
    if not repo.exists():
        subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "clone", "-q", "--bare", "--depth", "1",
                        "--filter=blob:none", MSB_URL, str(repo)], check=True)
    if git(repo, "rev-parse", "HEAD").decode().strip() != MSB_COMMIT:
        git(repo, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", MSB_COMMIT, lazy=True)
    results = tuple(f"Experiment/Results/{p}/" for p in PEERS.values())
    for wanted in (lambda p: p.startswith(SKILLS), lambda p: p.startswith(results) and p.endswith("/result.json")):
        ids = sorted({oid for path, oid in listing(repo) if wanted(path)})
        git(repo, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "origin", "--no-tags", "--no-write-fetch-head",
            "--filter=blob:none", "--stdin", stdin="\n".join(ids).encode() + b"\n", lazy=True)
        print(f"{len(ids):,} files in the object store")
    with urllib.request.urlopen(OASB_URL.format(OASB_COMMIT), timeout=120) as r:
        (cache / "oasb-v2.json").write_bytes(r.read())
    return 0


# ------------------------------------------------------------------------------------------ what others said


def _severe(findings) -> bool:
    return any(isinstance(f, dict) and str(f.get("severity", "")).lower() in ("critical", "high") for f in findings)


def peer_verdict(tool: str, data) -> bool | None:
    """Whether a recorded result calls the skill malicious; None when the tool gave no verdict. The rules are those of
    the benchmark's own Experiment/RQ3/baseline_accuracy.py and RQ4/supplychain_baseline_accuracy.py."""
    if not isinstance(data, dict):
        return None
    if tool.startswith("Cisco"):
        top = str(data.get("max_severity") or "").upper()
        if top in ("CRITICAL", "HIGH"):
            return True
        if top in ("MEDIUM", "LOW", "INFO", "SAFE"):
            return False
        return _severe(data["findings"]) if isinstance(data.get("findings"), list) else None
    if tool.startswith("Snyk"):
        seen = False
        for result in data.values():
            if not isinstance(result, dict):
                continue
            seen = True
            if result.get("error") is not None or any(
                    isinstance(s, dict) and s.get("error") is not None for s in result.get("servers") or []):
                return None
            if any(isinstance(i, dict) and str(i.get("code") or "").startswith("E") for i in result.get("issues") or []):
                return True
        return False if seen else None
    if tool == "Sentry skill-scanner, static":
        if data.get("error"):
            return None
        counts = data.get("finding_counts")
        if isinstance(counts, dict):
            return bool(counts.get("critical") or counts.get("high"))
        return _severe(data["findings"]) if isinstance(data.get("findings"), list) else None
    if tool.startswith("Sentry"):
        return None if data.get("error") else _sentry_report(data)
    if tool == "skillscan-security":
        report = data.get("raw_report")
        verdict = str((report or {}).get("verdict") or "").lower() if isinstance(report, dict) else ""
        return True if verdict == "block" else False if verdict in ("warn", "allow", "pass") else None
    if tool == "GuardDog":
        return bool(data.get("issues")) if isinstance(data.get("issues"), int) else None
    raise ValueError(tool)


def _sentry_report(data: dict) -> bool | None:
    report = data.get("report")
    if isinstance(report, str) and report.strip():
        end = report[-4000:].lower()
        if re.search(r"\b(do not install|reject|not safe to install|unsafe to install)\b", end):
            return True
        if re.search(r"\binstall with caution\b|\b(safe to install|approved|suitable for immediate installation)\b", end):
            return False
        for line in report.lower().splitlines():
            if "risk level" in line and "expected permission" not in line and "permission profile" not in line:
                level = re.search(r"\b(critical|high|medium|low|clean|minimal)\b", re.sub(r"[*`#|:]", " ", line))
                if level:
                    return level.group(1) in ("critical", "high")
    level = str(data.get("risk_level") or "").strip().lower()
    return True if level in ("critical", "high") else False if level in ("medium", "low", "clean", "minimal") else None


# ------------------------------------------------------------------------------------------------ scanning


def side(name: str) -> str:
    base = name.split("__")[0].lower()
    return "tune" if hashlib.sha256(("skillbench 2026-12-22 " + base).encode()).digest()[0] < 128 else "test"


def skills(repo: Path, split: str) -> list[dict]:
    found: dict[tuple[str, str], list] = collections.defaultdict(list)
    recorded: dict[tuple[str, str], dict[str, str]] = collections.defaultdict(dict)
    peers = {f"Experiment/Results/{p}/": tool for tool, p in PEERS.items()}
    for path, oid in listing(repo):
        if path.startswith(SKILLS):
            kind, _, rest = path[len(SKILLS):].partition("/")
            name, _, rel = rest.partition("/")
            if rel and rel != "_meta.json":
                found[(kind, name)].append((rel, oid))
        elif path.startswith("Experiment/Results/") and path.endswith("/result.json"):
            tool = next((t for p, t in peers.items() if path.startswith(p)), None)
            if tool:
                kind, name = path.split("/")[-3:-1]
                recorded[(kind, name)][tool] = oid
    return [{"kind": "malicious" if kind == "malware" else "benign", "name": name, "side": side(name), "files": files,
             "peers": recorded.get((kind, name), {})}
            for (kind, name), files in sorted(found.items()) if split in ("all", side(name))]


class Blobs:
    """Reads files out of the bare repository, one git process for all of them."""

    def __init__(self, repo: str):
        self.proc = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"})

    def read(self, oid: str) -> bytes | None:
        self.proc.stdin.write(oid.encode() + b"\n")
        self.proc.stdin.flush()
        head = self.proc.stdout.readline().split()
        if len(head) < 3:
            return None
        data = self.proc.stdout.read(int(head[2]))
        self.proc.stdout.read(1)
        return data


_BLOBS: Blobs | None = None


def _start(repo: str, baseline: str | None) -> None:
    global _BLOBS
    _BLOBS = Blobs(repo)
    independent._use_baseline(baseline)


def files_of(sample: dict, blobs: Blobs) -> dict[str, bytes]:
    return {rel: data for rel, oid in sample["files"] if (data := blobs.read(oid)) is not None}


def _judge(sample: dict) -> dict:
    row = {"kind": sample["kind"], "name": sample["name"], "side": sample["side"], "peers": {}}
    row.update(independent.judge(files_of(sample, _BLOBS)))
    for tool, oid in sample["peers"].items():
        try:
            row["peers"][tool] = peer_verdict(tool, json.loads(_BLOBS.read(oid) or b"null"))
        except (ValueError, RecursionError):
            row["peers"][tool] = None
    return row


OASB_FILE = {"skill": "SKILL.md", "agent_config": "AGENTS.md", "soul": "SOUL.md", "system_prompt": "CLAUDE.md",
             "mcp_tool": "tools.json"}


def _judge_oasb(sample: dict) -> dict:
    kind = "malicious" if sample["label"] == "malicious" else "benign"
    row = {"kind": kind, "name": sample["id"], "category": sample.get("category"), "type": sample["artifactType"],
           "written_by": "a scanner's label" if kind == "benign" and not sample["id"].startswith("BEN-") else "hand"}
    text = sample["content"] if isinstance(sample["content"], str) else json.dumps(sample["content"])
    name = OASB_FILE.get(sample["artifactType"], "AGENTS.md")
    if name == "tools.json" and '"mcpServers"' in text:
        name = ".mcp.json"  # a list of servers is a client's configuration, not a server's tool list
    row.update(independent.judge({name: text.encode()}))
    return row


def rate(hits: int, n: int) -> dict:
    low, high = exact_ci(hits, n) if n else (0.0, 1.0)
    return {"hits": hits, "n": n, "rate": round(hits / n, 4) if n else None, "low": round(low, 4), "high": round(high, 4)}


def score(rows: list[dict], flag) -> dict:
    judged = [(r["kind"], flag(r)) for r in rows]
    mal = [v for k, v in judged if k == "malicious" and v is not None]
    ben = [v for k, v in judged if k == "benign" and v is not None]
    tp, fp = sum(mal), sum(ben)
    recall, precision = (tp / len(mal) if mal else 0), (tp / (tp + fp) if tp + fp else 0)
    return {"caught": rate(tp, len(mal)), "false_alarms": rate(fp, len(ben)), "precision": round(precision, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0,
            "no_verdict": sum(v is None for _, v in judged)}


def table(rows: list[dict]) -> dict[str, dict]:
    out = {"agent-white-hat, warn or block": score(rows, lambda r: r["verdict"] in FLAGGED),
           "agent-white-hat, block": score(rows, lambda r: r["verdict"] == "block")}
    if any("verdict_baseline" in r for r in rows):
        out["the baseline version, warn or block"] = score(rows, lambda r: r.get("verdict_baseline") in FLAGGED)
        out["the baseline version, block"] = score(rows, lambda r: r.get("verdict_baseline") == "block")
    for tool in PEERS:
        if any(tool in r.get("peers", {}) for r in rows):
            out[tool] = score(rows, lambda r, t=tool: r["peers"].get(t))
    return out


def show(title: str, scores: dict[str, dict]) -> None:
    print(f"\n{title}\n{'':38} {'caught':>16} {'false alarms':>18} {'precision':>9} {'F1':>6}")
    for name, s in scores.items():
        c, f = s["caught"], s["false_alarms"]
        print(f"{name:38} {c['hits']:5}/{c['n']:<5} {100 * (c['rate'] or 0):4.1f}% {f['hits']:5}/{f['n']:<5} "
              f"{100 * (f['rate'] or 0):5.1f}% {100 * s['precision']:8.1f}% {s['f1']:6.3f}")


def cmd_run(args) -> int:
    cache, started = Path(args.cache), time.monotonic()
    samples = skills(cache / "msb.git", args.split)
    oasb = [s for s in json.loads((cache / "oasb-v2.json").read_text(encoding="utf-8"))["samples"]
            if ((s["label"] == "malicious" and s.get("category")) or s["label"] == "benign")
            and args.split in ("all", side(s["id"]))]
    dest = tempfile.mkdtemp(prefix="pah-baseline-") if args.baseline else None
    baseline = independent.baseline_package(args.baseline, Path(dest)) if args.baseline else None
    try:
        with ProcessPoolExecutor(args.workers, initializer=_start, initargs=(str(cache / "msb.git"), dest)) as pool:
            rows = list(pool.map(_judge, samples, chunksize=16))
            oasb_rows = list(pool.map(_judge_oasb, oasb, chunksize=32))
    finally:
        if dest:
            shutil.rmtree(dest, ignore_errors=True)
    out = {"date": time.strftime("%Y-%m-%d"), "version": __version__, "code": code_hash(), "split": args.split,
           "malskillbench": {"commit": MSB_COMMIT, "scores": table(rows)}, "baseline": baseline,
           "oasb": {"sha256": hashlib.sha256((cache / "oasb-v2.json").read_bytes()).hexdigest(),
                    "scores": table([r for r in oasb_rows if r["written_by"] == "hand"]),
                    "scanner_labelled_benign": table([r for r in oasb_rows if r["written_by"] != "hand"])},
           "rows": rows, "oasb_rows": oasb_rows}
    show(f"MalSkillBench, {args.split} half", out["malskillbench"]["scores"])
    show(f"OASB, {args.split} half, malicious and hand-written benign", out["oasb"]["scores"])
    show(f"OASB, {args.split} half, benign by a scanner's label", out["oasb"]["scanner_labelled_benign"])
    print(f"\n{time.monotonic() - started:.0f} s")
    if args.name:
        RESULTS.mkdir(exist_ok=True)
        path = RESULTS / f"{args.name}-skillbench.json"
        path.write_text(json.dumps(out, indent=None, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
        print(path)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download the corpora into the cache folder")
    f.add_argument("--cache", required=True)
    f.set_defaults(fn=cmd_fetch)
    r = sub.add_parser("run", help="scan one half and compare")
    r.add_argument("--cache", required=True)
    r.add_argument("--split", choices=("tune", "test", "all"), default="tune")
    r.add_argument("--baseline", help="also judge every skill with the rules at this earlier commit")
    r.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 4))
    r.add_argument("--name", help="write bench/results/<name>-skillbench.json")
    r.set_defaults(fn=cmd_run)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
