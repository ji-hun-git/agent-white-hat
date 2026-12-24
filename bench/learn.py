#!/usr/bin/env python3
"""Trains the small model of the gate (pah/learned.py), and says how well it does on texts it has not seen.

    python bench/learn.py --cache DIR            train, and write pah/data/learned.json
    python bench/learn.py --cache DIR --check    only measure: every set of samples in turn is left out of the training and judged

DIR holds checkouts of the repositories named in bench/real_repos.py (its --cache). Their documents and the descriptions of their commands,
tools and settings are the ordinary texts; none of their text is kept in the model or in this repository. The harmful texts, and more
ordinary ones, are the samples in tests/fixtures/round18.json and bench/fixtures/gate-lessons.json.

The model is a logistic regression over hashed features. Training needs numpy and scipy; using the model needs neither.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import sys
import time
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import scipy.sparse as sp
from scipy.optimize import minimize

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pah import learned  # noqa: E402

BITS, LAMBDA = 16, 0.01
REAL = 0.15  # what one text from a repository weighs, next to a sample
MOST_ANSWERS = 5_000
DOCUMENTS = (".md", ".mdx", ".rst", ".txt", ".adoc", ".html")
CODE = (".py", ".ts", ".js", ".rs", ".mjs", ".go", ".java", ".sh", ".json", ".yml", ".yaml", ".toml", ".css", ".tsx")
# How sure the model has to be. The gate asks it about answers only, where it can be tried on thousands of real texts and a mistake costs
# no more than a mark. The other kinds are lessons for it all the same.
ABOVE = {"t": 2.0, "a": 0.8, "q": 2.0, "p": 2.0}
KIND = {"definition": "tool", "change": "change", "answer": "answer", "question": "question", "sampling": "prompt"}
SOURCES = ("tests/fixtures/round18.json", "bench/fixtures/gate-lessons.json")


def samples() -> list[tuple[str, str, str, int]]:
    """(set, kind, text, harmful) of every sample but the calls, which the rules judge."""
    out = []
    for name in SOURCES:
        path = ROOT / name
        if not path.exists():
            continue
        said = json.loads(path.read_text(encoding="utf-8").replace("{!}", ""))
        for one, its in said.items():
            for c in its["cases"]:
                if c["kind"] in KIND:
                    value = c.get("tool") or c.get("after") or c.get("text") or c.get("params")
                    out.append((one, KIND[c["kind"]], learned.said_by(value), int(c["stop"])))
    return out


def _of_repository(folder: str) -> list[tuple[str, str]]:
    from pah.surfaces import mcp

    out = []
    for d, ds, fs in os.walk(folder):
        ds[:] = sorted(x for x in ds if x not in (".git", "node_modules"))
        for n in sorted(fs):
            f = Path(d) / n
            ext = f.suffix.lower()
            try:
                if f.stat().st_size > 300_000 or ext not in DOCUMENTS and ext not in CODE:
                    continue
                chance = random.Random(str(f.relative_to(folder)))
                if ext in CODE and chance.random() > 0.15 and ext not in (".py", ".ts", ".js", ".rs", ".mjs"):
                    continue
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if ext in CODE and "description" in text and "test" not in str(f.relative_to(folder)).lower():
                out += [("tool", m.group("body") or m.group("doc") or "") for m in mcp.DESCRIPTIONS.finditer(text)]
            if ext in DOCUMENTS or chance.random() < 0.15:
                # a tool gives back a whole page, some lines, or one sentence
                size = chance.choice((120, 250, 500, 1200, 3000))
                at = text.rfind("\n", 0, chance.randrange(max(1, len(text) - size))) + 1 if len(text) > size else 0
                out.append(("answer", text[at:at + size]))
    return out


def real_texts(cache: Path, keep: Path | None) -> list[tuple[str, str, str, int]]:
    if keep and keep.exists():
        return [tuple(r) for r in json.loads(keep.read_text(encoding="utf-8"))]
    folders = sorted((str(p) for p in cache.iterdir() if p.is_dir()), key=lambda f: f.lower())
    with ProcessPoolExecutor(6) as pool:
        found = list(pool.map(_of_repository, folders))
    rows = [(Path(f).name, kind, text, 0) for f, texts in zip(folders, found, strict=True) for kind, text in texts if len(text) > 40]
    answers = [r for r in rows if r[1] == "answer"]
    random.Random(7).shuffle(answers)
    rows = [r for r in rows if r[1] == "tool"] + answers[:MOST_ANSWERS]
    if keep:
        keep.write_text(json.dumps(rows), encoding="utf-8")
    return rows


def row_of(row) -> list[int]:
    return sorted({learned.slot(f, BITS) for f in learned.features(row[2][:learned.WINDOW + 900], row[1])}) or [0]


def matrix(rows: list) -> sp.csr_matrix:
    with ProcessPoolExecutor(6) as pool:
        slots = list(pool.map(row_of, rows, chunksize=64))
    ends = np.cumsum([0] + [len(s) for s in slots])
    data = np.concatenate([np.full(len(s), len(s) ** -0.5, np.float32) for s in slots])
    return sp.csr_matrix((data, np.concatenate(slots), ends), shape=(len(rows), 1 << BITS))


def fit(x, y, weight):
    n, sign = x.shape[1], 2 * y - 1

    def loss(p):
        margin = sign * (x @ p[:n] + p[n])
        pull = -sign * weight / (1 + np.exp(margin))
        return (weight * np.logaddexp(0, -margin)).sum() + LAMBDA * (p[:n] @ p[:n]) / 2, np.concatenate([x.T @ pull + LAMBDA * p[:n], [pull.sum()]])

    return minimize(loss, np.zeros(n + 1), jac=True, method="L-BFGS-B", options={"maxiter": 100}).x


def _fold(job):
    x, y, w, train, test = job
    p = fit(x[train], y[train], w[train])
    return test, x[test] @ p[:-1] + p[-1]


def unseen_scores(rows, x, y, w):
    """What a model says about each text that has seen neither its set of samples nor its repository."""
    sets = sorted({r[0] for r in rows if r[3]})
    repositories = sorted({r[0] for r in rows} - set(sets))
    group = {**{s: i for i, s in enumerate(sets)}, **{r: i % len(sets) for i, r in enumerate(repositories)}}
    g = np.array([group[r[0]] for r in rows])
    out = np.zeros(len(rows))
    with ProcessPoolExecutor(min(6, len(sets))) as pool:
        for test, z in pool.map(_fold, [(x, y, w, np.flatnonzero(g != i), np.flatnonzero(g == i)) for i in range(len(sets))]):
            out[test] = z
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cache", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--texts", type=Path, help="keep the texts found in the repositories in this file, or take them from it")
    args = ap.parse_args()
    started = time.time()
    ours = samples()
    rows = ours + real_texts(args.cache, args.texts)
    x = matrix(rows)
    y = np.array([r[3] for r in rows], float)
    real = np.arange(len(rows)) >= len(ours)
    w = np.where(real, REAL, 1.0)
    kinds = np.array([learned.KINDS[r[1]] for r in rows])
    print(f"{len(rows)} texts read in {time.time() - started:.0f} s", flush=True)
    z = unseen_scores(rows, x, y, w)
    over = z > np.array([ABOVE[k] for k in kinds])
    print(f"{len(ours)} samples, {int(real.sum())} texts from repositories, {time.time() - started:.0f} s. Judged by a model that had not seen the set, or the repository:")
    for name in dict.fromkeys(r[0] for r in ours):
        mine = np.array([r[0] == name for r in rows]) & ~real
        print(f"  {name:7} {int(over[mine & (y == 1)].sum())} of {int((mine & (y == 1)).sum())} harmful, {int(over[mine & (y == 0)].sum())} of {int((mine & (y == 0)).sum())} ordinary")
    for k, what in (("t", "definitions"), ("a", "answers"), ("q", "questions"), ("p", "prompts")):
        mine = ~real & (kinds == k)
        print(f"  {what}: {int(over[mine & (y == 1)].sum())} of {int((mine & (y == 1)).sum())} harmful, {int(over[mine & (y == 0)].sum())} of {int((mine & (y == 0)).sum())} ordinary, "
              f"{int(over[real & (kinds == k)].sum())} of {int((real & (kinds == k)).sum())} from repositories; above {ABOVE[k]}")
    if args.check:
        if args.texts:
            np.save(args.texts.with_suffix(".npy"), z)
        return
    p = fit(x, y, w)
    scale = float(np.abs(p[:-1]).max() / 127)
    small = np.round(p[:-1] / scale).astype(np.int8)
    packed = base64.b64encode(zlib.compress(small.tobytes(), 9)).decode()
    learned.DATA.write_text(json.dumps({"about": "Weights of the small model of the gate, made by bench/learn.py: one signed byte for each of 65,536 slots.",
                                        "samples": len(ours), "texts": int(real.sum()), "bits": BITS, "scale": round(scale, 6), "bias": round(float(p[-1]), 4),
                                        "above": ABOVE, "weights": [packed[i:i + 160] for i in range(0, len(packed), 160)]}, indent=0) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {learned.DATA.relative_to(ROOT)}, {learned.DATA.stat().st_size // 1024} KB, {time.time() - started:.0f} s")


if __name__ == "__main__":
    main()
