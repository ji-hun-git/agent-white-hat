#!/usr/bin/env python3
"""Build pah/data/compromised.json: versions of packages that are known malicious releases.

Sources, read here and nowhere at run time:

  GitHub Advisory Database (CC BY 4.0)    malware advisories, and reviewed advisories for embedded malicious code
                                          (CWE-506) or titled as malware or a takeover, that name a package in the
                                          bundled lists of established packages
                                          (pah/data/popular-*.txt and known-*.txt). Every package such an advisory
                                          names is kept, not only the established one: a takeover lists them together.
  Datadog malicious software packages     the packages its manifests list with versions, which are the compromised
  dataset (Apache-2.0)                    releases of otherwise legitimate packages (the tens of thousands listed
                                          without versions were malicious from the start and are left out).
  Datadog indicators of compromise        Shai-Hulud 2.0 (795 packages, seven vendors' lists consolidated) and
  (Apache-2.0)                            TeamPCP's npm and PyPI releases.
  pah/data/incidents.json                 versions the incident catalog names that no source above lists (EXTRA).

Withdrawn advisories are left out (GitHub withdraws duplicates and reissues them), and so are advisories that only
say a package depended on a malicious one (EXCLUDE): the malicious package is listed itself. Datadog's files are read
at the commits below, so a rebuild gives the same list until they are moved forward.

    GITHUB_TOKEN=... python scripts/build_compromised.py      # fetch everything, then write the data file
    python scripts/build_compromised.py --save DIR            # also keep what was fetched in DIR
    python scripts/build_compromised.py --raw DIR             # build from files saved earlier (fetch what is missing)

The advisory search takes about 700 requests; GitHub allows 60 an hour without a token, so give it one (no scopes).
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
DATA = ROOT / "pah" / "data"
OUT = DATA / "compromised.json"
API = "https://api.github.com/advisories"
KINDS = {"malware": {"type": "malware"}, "reviewed": {"type": "reviewed"}}
# A reviewed advisory counts when it is filed as embedded malicious code (CWE-506). Takeovers filed under another
# weakness (@solana/web3.js 1.95.6 is CWE-200) count only when the title says the release itself was malware or a
# backdoor and every range it lists names its first bad version: an ordinary vulnerability titled "account takeover"
# or "hijack" lists every release before its fix ("< 1.6.11") and is not a malicious release.
MALWARE_TITLE = re.compile(r"\b(?:malware|backdoor(?:ed)?)\b|\bmodified package published\b"
                           r"|\bcompromised (?:version|release|package)s?\b", re.I)
ECOSYSTEMS = {"npm": ("npm", ("popular-npm.txt", "known-npm.txt")), "pypi": ("pip", ("popular-pypi.txt", "known-pypi.txt"))}
BATCH = 150

DATASET = "26c672619cdf8c05eb945b133278825a98bd2166"  # DataDog/malicious-software-packages-dataset, 2026-12-11
IOCS = "33e44afbb1b72f3da4f990096d216a44a28c7b72"  # DataDog/indicators-of-compromise, 2026-04-13
RAW = "https://raw.githubusercontent.com/DataDog"
FILES = {
    "datadog-npm.json": f"{RAW}/malicious-software-packages-dataset/{DATASET}/samples/npm/manifest.json",
    "datadog-pypi.json": f"{RAW}/malicious-software-packages-dataset/{DATASET}/samples/pypi/manifest.json",
    "datadog-shai-hulud-2.csv": f"{RAW}/indicators-of-compromise/{IOCS}/shai-hulud-2.0/consolidated_iocs.csv",
    "datadog-teampcp.csv": f"{RAW}/indicators-of-compromise/{IOCS}/teampcp/iocs.csv",
}
SOURCES = {
    "ghsa": {"name": "GitHub Advisory Database", "url": "https://github.com/advisories", "license": "CC-BY-4.0"},
    "datadog-dataset": {"name": "Datadog malicious software packages dataset",
                        "url": f"https://github.com/DataDog/malicious-software-packages-dataset/tree/{DATASET}/samples",
                        "license": "Apache-2.0"},
    "datadog-shai-hulud-2": {"name": "Datadog indicators of compromise: Shai-Hulud 2.0",
                             "url": f"https://github.com/DataDog/indicators-of-compromise/blob/{IOCS}/shai-hulud-2.0/"
                                    "consolidated_iocs.csv", "license": "Apache-2.0"},
    "datadog-teampcp": {"name": "Datadog indicators of compromise: TeamPCP",
                        "url": f"https://github.com/DataDog/indicators-of-compromise/blob/{IOCS}/teampcp/iocs.csv",
                        "license": "Apache-2.0"},
    "incidents": {"name": "agent-white-hat incident catalog", "url": "docs/incidents.md", "license": "MIT"},
}

EXCLUDE = {
    "GHSA-qj3p-xc97-xw74": "MetaMask SDK only depended on debug 4.4.2, which is listed itself",
    "GHSA-98x5-vq43-vc5p": "semantic-router only depended on the litellm releases, which are listed themselves",
}

# (ecosystem, name, versions, incident id, source): versions no other source lists, cited through the incident catalog
# unless a source is given. Nx's own advisory stays published while the database's copy was withdrawn.
NX = "https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c"
EXTRA = [
    *[("npm", "nx", f"= {v}", "s1ngularity-nx", NX)
      for v in ("20.9.0", "20.10.0", "20.11.0", "20.12.0", "21.5.0", "21.6.0", "21.7.0", "21.8.0")],
    *[("npm", f"@nx/{p}", f"= {v}", "s1ngularity-nx", NX)
      for p in ("devkit", "js", "workspace", "node") for v in ("20.9.0", "21.5.0")],
    ("npm", "@nx/eslint", "= 21.5.0", "s1ngularity-nx", NX),
    ("npm", "@nx/key", "= 3.2.0", "s1ngularity-nx", NX),
    ("npm", "@nx/enterprise-cloud", "= 3.2.0", "s1ngularity-nx", NX),
    ("npm", "@subql/common", "= 5.8.3", "subql-common", ""),
    ("npm", "cline", "= 2.3.0", "clinejection", ""),
    ("npm", "postmark-mcp", ">= 1.0.16", "postmark-mcp", ""),
    ("crates", "arrayref", "= 0.3.10", "arrayref-crates", ""),
    ("crates", "internment", "= 0.8.7", "arrayref-crates", ""),
    ("crates", "append-only-vec", "= 0.1.9", "arrayref-crates", ""),
    ("crates", "proc-macro1", "= 1.0.107", "arrayref-crates", ""),
    ("rubygems", "strutil-core", "= 1.0.1", "testmetest-worm", ""),
    ("pypi", "pystr-codec", "*", "testmetest-worm", ""),
    ("pypi", "pymilvus", "= 3.0.6", "pymilvus-hijack", ""),
    ("pypi", "zotero-mcp-server", "= 0.18.1", "zotero-mcp-server", ""),
    *[("pypi", name, "*", "wallet-packages", "") for name in (
        "bip39-utils", "defi-signer-utils", "eth-account-utils", "eth-keychain-utils", "eth-keystore-utils", "eth-seed-utils",
        "eth-signer-utils", "eth-wallet-utils", "py-eth-keystore", "py-eth-wallet", "py-solana-wallet", "tron-wallet-utils",
        "walletconnect-utils", "web3-wallet-utils")],
    ("pypi", "mailreader", "= 2.7.1", "devgating", ""),
    ("pypi", "mailreader", "= 2.7.2", "devgating", ""),
    ("pypi", "confext", "= 0.7.2", "devgating", ""),
]

# Campaigns the catalog describes, by the words their advisories use or by the packages they hit.
CAMPAIGNS = [
    (re.compile(r"shai[- ]?hulud", re.I), "shai-hulud"),
    (re.compile(r"chaindrop", re.I), "chaindrop"),
    (re.compile(r"s1ngularity", re.I), "s1ngularity-nx"),
]
BY_NAME = [
    (re.compile(r"^(?:nx|@nx/.+)$"), "s1ngularity-nx"),
    (re.compile(r"^(?:keyv|@keyv/.+|cacheable|@cacheable/.+|cache-manager|cacheable-request|flat-cache|file-entry-cache)$"),
     "chaindrop"),
    (re.compile(r"^(?:@ctrl/tinycolor|ngx-bootstrap|ngx-toastr)$"), "shai-hulud"),
    (re.compile(r"^litellm$"), "litellm-pth"),
]


def established(files) -> list[str]:
    seen: dict[str, None] = {}
    for f in files:
        for line in (DATA / f).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                seen.setdefault(line, None)
    return list(seen)


def _get(url: str, token: str = "") -> tuple[bytes, str | None]:
    headers = {"User-Agent": "agent-white-hat-build"}
    if url.startswith(API):
        headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        if token:
            headers["Authorization"] = f"Bearer {token}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as resp:
                link = resp.headers.get("Link") or ""
                nxt = next((m.group(1) for m in re.finditer(r'<([^>]+)>;\s*rel="next"', link)), None)
                return resp.read(), nxt
        except OSError as err:
            if attempt == 3:
                raise
            sys.stderr.write(f"retrying after {err}\n")
            time.sleep(10 * (attempt + 1))
    raise AssertionError


def fetch_advisories(eco: str, kind: str, token: str) -> list:
    gh_eco, files = ECOSYSTEMS[eco]
    names = established(files)
    found: dict[str, dict] = {}
    for i in range(0, len(names), BATCH):
        query = {**KINDS[kind], "ecosystem": gh_eco, "affects": ",".join(names[i:i + BATCH]), "per_page": "100"}
        url: str | None = API + "?" + urllib.parse.urlencode(query)
        while url:
            body, url = _get(url, token)
            found.update((a["ghsa_id"], a) for a in json.loads(body))
        print(f"{eco} {kind}: {min(i + BATCH, len(names))}/{len(names)} names, {len(found)} advisories", file=sys.stderr)
    return list(found.values())


def inputs(raw: str | None, save: str | None) -> dict[str, str]:
    """Every input file by name: advisories as JSON text, Datadog's files as they are."""
    token = os.environ.get("GITHUB_TOKEN", "")
    out = {}
    wanted = [f"{kind}-{eco}.json" for eco in ECOSYSTEMS for kind in KINDS] + list(FILES)
    for name in wanted:
        path = Path(raw) / name if raw else None
        if path is not None and path.exists():
            out[name] = path.read_text(encoding="utf-8")
            continue
        if name in FILES:
            out[name] = _get(FILES[name])[0].decode("utf-8")
        else:
            kind, eco = name[:-5].split("-", 1)
            out[name] = json.dumps(fetch_advisories(eco, kind, token))
        if save:
            Path(save).mkdir(parents=True, exist_ok=True)
            (Path(save) / name).write_text(out[name], encoding="utf-8")
    return out


def _takeover(adv: dict) -> bool:
    if not MALWARE_TITLE.search(adv.get("summary") or ""):
        return False
    for vuln in adv.get("vulnerabilities") or []:
        ranges = (vuln.get("vulnerable_version_range") or "").strip()
        if not ranges or not re.match(r"(?:=|>=?)\s*\d", ranges) or re.match(r">=?\s*0(?:\.0)*\s*(?:,|$)", ranges):
            return False
    return True


def _versions(text: str) -> str | None:
    text = re.sub(r"\s+", " ", (text or "").strip())
    if not text:
        return None
    if re.fullmatch(r">=? ?0(?:\.0)*", text):
        return "*"
    return text


def _exact_list(text: str) -> list[str]:
    return [v for v in (x.strip() for x in re.split(r"[,;|]", text or "")) if re.fullmatch(r"v?\d[\w.+-]*", v)]


def _incident(name: str, words: str) -> str:
    for pattern, incident in CAMPAIGNS:
        if pattern.search(words):
            return incident
    return next((incident for pattern, incident in BY_NAME if pattern.match(name)), "")


def build(files: dict[str, str]) -> dict:
    from pah import compromised

    catalog = {i["id"]: i for i in json.loads((DATA / "incidents.json").read_text(encoding="utf-8"))["incidents"]}
    packages: dict[str, dict[str, list]] = {}

    def listed(eco: str, name: str, version: str) -> bool:
        key = compromised._key(version)
        rows = packages.get(eco, {}).get(name, [])
        return key is not None and any(r[0] == "*" or compromised._within(key, r[0]) for r in rows)

    def put(eco: str, name: str, versions: str, ref: str, when: str, what: str, incident: str) -> None:
        rows = packages.setdefault(eco, {}).setdefault(name, [])
        if not any(r[0] == versions for r in rows):
            rows.append([versions, ref, when, what[:110], incident])

    for kind in ("reviewed", "malware"):  # reviewed advisories first: they say what happened
        for eco in ECOSYSTEMS:
            for adv in sorted(json.loads(files[f"{kind}-{eco}.json"]), key=lambda a: a["ghsa_id"]):
                if adv.get("withdrawn_at") or adv["ghsa_id"] in EXCLUDE:
                    continue
                cwes = {c.get("cwe_id") for c in adv.get("cwes") or []}
                if kind == "reviewed" and "CWE-506" not in cwes and not _takeover(adv):
                    continue
                words = f"{adv.get('summary', '')} {adv.get('description', '')}"
                for vuln in adv.get("vulnerabilities") or []:
                    name = (vuln.get("package") or {}).get("name") or ""
                    versions = _versions(vuln.get("vulnerable_version_range") or "")
                    if name and versions:
                        put(eco, name, versions, adv["ghsa_id"], (adv.get("published_at") or "")[:10],
                            adv.get("summary") or "", _incident(name, words))
    for eco, name, versions, incident, source in EXTRA:
        entry = catalog[incident]
        put(eco, name, versions, source or entry["refs"][0], entry["when"], entry["name"], incident)
    lists = []
    for row in csv.DictReader(io.StringIO(files["datadog-shai-hulud-2.csv"])):
        lists.append(("npm", row["package_name"], row["package_versions"], "datadog-shai-hulud-2", "shai-hulud"))
    for row in csv.DictReader(io.StringIO(files["datadog-teampcp.csv"])):
        eco = {"npm package": "npm", "pypi package": "pypi"}.get(row["artifact_type"].strip().lower())
        if eco:
            lists.append((eco, row["name"], row["affected_versions"], "datadog-teampcp", ""))
    for eco in ECOSYSTEMS:
        for name, versions in sorted(json.loads(files[f"datadog-{eco}.json"]).items()):
            if versions:  # the ones listed without versions were malicious from their first release
                lists.append((eco, name, ",".join(versions), "datadog-dataset", ""))
    for eco, name, text, source, incident in lists:
        name = name.strip()
        fresh = [v for v in _exact_list(text) if not listed(eco, name, v)]
        if name and fresh:
            put(eco, name, " || ".join(f"= {v}" for v in fresh), source, "", "", incident or _incident(name, ""))
    for eco in packages:
        packages[eco] = dict(sorted(packages[eco].items(), key=lambda kv: kv[0].lower()))
    count = sum(len(r[0].split("||")) for e in packages.values() for rows in e.values() for r in rows)
    return {
        "about": "Versions of packages that are known malicious releases: account takeovers, hijacked release "
                 "workflows and the worms that spread through them. Built by scripts/build_compromised.py; each "
                 "entry is [versions, source (an advisory id, a URL or a key of sources), published, summary, "
                 "incident id]. Versions: '= 1.2.3', '>= 1.0.0, < 1.2.11' (all must hold), alternatives joined by "
                 "' || ', or '*' for every version.",
        "built": date.today().isoformat(),
        "sources": SOURCES,
        "entries": count,
        "packages": dict(sorted(packages.items())),
    }


def write(data: dict) -> None:
    """One package per line, so a rebuild shows up in review as the packages that changed."""
    head = {k: v for k, v in data.items() if k != "packages"}
    lines = ["{"] + [f" {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}," for k, v in head.items()]
    lines.append(' "packages": {')
    ecos = list(data["packages"])
    for i, eco in enumerate(ecos):
        lines.append(f"  {json.dumps(eco)}: {{")
        items = list(data["packages"][eco].items())
        for j, (name, rows) in enumerate(items):
            comma = "," if j < len(items) - 1 else ""
            lines.append(f"   {json.dumps(name, ensure_ascii=False)}: {json.dumps(rows, ensure_ascii=False)}{comma}")
        lines.append("  }" + ("," if i < len(ecos) - 1 else ""))
    lines += [" }", "}"]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    json.loads(OUT.read_text(encoding="utf-8"))  # still JSON


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--raw", help="build from files saved earlier with --save (anything missing is fetched)")
    ap.add_argument("--save", help="keep the fetched files in this folder")
    args = ap.parse_args()
    data = build(inputs(args.raw, args.save))
    write(data)
    per = {eco: len(v) for eco, v in data["packages"].items()}
    print(f"{OUT.relative_to(ROOT)}: {data['entries']} entries for {sum(per.values())} packages {per}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
