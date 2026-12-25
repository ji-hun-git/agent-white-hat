"""`pah pqc`: where a project relies on public-key cryptography that a large quantum computer would break.

Shor's algorithm breaks RSA, finite-field and elliptic-curve Diffie-Hellman, ECDSA and Ed25519 alike; hashes and
AES-256 are not affected in practice. No machine that can do it exists today, so nothing here is a finding and nothing
changes a scan's verdict. It is a list to plan from, in the order the work matters:

  exchange    key agreement and public-key encryption. Traffic recorded today can be decrypted later, so it goes first.
  signature   signing and certificates. A forgery needs the quantum computer at the time of the attack.
  ready       ML-KEM, ML-DSA, SLH-DSA and the hybrids that are already in place.

NIST IR 8547 (October 2026) deprecates the quantum-vulnerable algorithms after 2030 and disallows them after 2035.
Like every other check, this reads files and runs nothing.
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import itertools
import os
import re
from pathlib import Path

from . import pqversions, progress
from .lazyre import lazy
from .model import shown
from .readahead import Files
from .text import decode_bytes, in_comment, line_at, line_finder

SOURCE = "https://csrc.nist.gov/pubs/ir/8547/final"
SKIP_DIRS = {"node_modules", ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "site-packages", "vendor", "third_party", "dist", "build",
             "target", ".next", ".nuxt", ".tox", ".cache", "coverage"}
CODE = {".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".go", ".rs", ".java", ".kt", ".kts", ".scala", ".cs",
        ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".swift", ".rb", ".php", ".sh", ".bash", ".zsh", ".ps1", ".tf", ".dart", ".ex", ".exs", ".sol"}
CONFIG = {".conf", ".cfg", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".json", ".env", ".properties", ""}
KEYS = {".pem", ".crt", ".cer", ".key", ".pub", ".p8"}
MAX_BYTES, MAX_FILES = 1_000_000, 50_000

PQ_NAME = lazy(r"ml-?kem|kyber|sntrup761|ml-?dsa|dilithium|slh-?dsa|sphincs|falcon-?(?:512|1024)|fn-?dsa|\bxmss\b|\blms_", re.I)

# (kind, algorithm, pattern). Calls and quoted algorithm names, not words in prose. Every gap is bounded.
_WEB = r"(?:\bname\s{0,3}:\s{0,3}|\bgenerateKey\s{0,3}\(\s{0,3})[\"']"  # Web Crypto names an algorithm this way
_RULES = [
    ("ready", "ML-KEM", r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|mlkem768x25519-sha256|mlkem768nistp256-sha256)\b|\bml[-_]?kem[-_]?(?:512|768|1024)\b|\bMLKEM(?:512|768|1024)\w*"),
    ("ready", "sntrup761", r"\bsntrup761x25519-sha512(?:@openssh\.com)?\b"),
    ("ready", "ML-DSA", r"\bml[-_]?dsa[-_]?(?:44|65|87)\b"),
    ("ready", "SLH-DSA", r"\bslh[-_]?dsa[-_]?(?:sha2|shake)[-_]?\d{3}[sf]\b"),
    ("exchange", "RSA encryption", r"\bCipher\.getInstance\s*\(\s*\"RSA\b|\bRSAEncryptionPadding\.|\b[rR][sS][aA]\w{0,30}\.(?:Encrypt|encrypt|public_encrypt)(?:Value)?\s*\(|"
                                   r"\bopenssl_(?:public_encrypt|private_decrypt|seal|open)\s*\(|\bprivateDecrypt\s*\(|\bpublic_encrypt\b|\bnew\s+(?:NodeRSA|JSEncrypt)\b|"
                                   r"\bopenssl\s+rsautl\b|\bRSA_public_encrypt\s*\(|"
                                   r"[\"']RSA-OAEP(?:-256)?[\"']|\bRSA/ECB/\w+|\bpublicEncrypt\s*\(|\bPKCS1_OAEP\.new\s*\(|\bEncrypt(?:OAEP|PKCS1v15)\s*\(|\bpadding\.OAEP\s*\("),
    ("exchange", "X25519", r"\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\(|\bCurve25519\.KeyAgreement\b|\bx(?:25519|448)\.(?:getSharedSecret|scalarMult)\w*\s*\(|\bgolang\.org/x/crypto/nacl/box\b|"
                           r"\b(?:sodium_)?crypto_(?:box_(?:easy|seal|open_easy|seal_open|seed_keypair)|scalarmult|kx_\w{4,40})\s*\(|\bsodium_crypto_box\w{0,30}\s*\(|\bSealedBox\s*\(|\bEVP_PKEY_X(?:25519|448)\b|"
                           r"\bagreement::X25519\b|\bage-keygen\b|\bwg\s+genkey\b|\bopenssl\s+genpkey\b[^\n]{0,80}[xX](?:25519|448)\b|(?:KeyPairGenerator|KeyAgreement)\.getInstance\s*\(\s*\"X(?:DH|25519|448)\"|"
                           r"\bX25519PrivateKey\.generate|\bx25519_dalek\b|\becdh\.X25519\s*\(|\bnacl\.(?:box|scalarMult)\b|\bnacl\.public\b|\bcrypto_(?:box|kx)_keypair\b|"
                           r"generateKeyPair(?:Sync)?\s*\(\s*[\"']x(?:25519|448)[\"']|"
                           + _WEB + r"X25519[\"']"),
    ("exchange", "ECDH", r"\bKeyAgreement\.getInstance\s*\(\s*\"ECDH\w{0,20}\"|\bP(?:256|384|521)\.KeyAgreement\b|\b(?:secp256k1|p256|p384|p521|secp\d{3}r1)\.getSharedSecret\s*\(|\bagreement::ECDH_P\d{3}\b|\bEVP_PKEY_derive\s*\(|"
                         r"\bdh_compute_key\s*\(|\bcreateECDH\s*\(|\bec\.ECDH\s*\(|\becdh\.P(?:256|384|521)\s*\(|\bECDiffieHellman(?:Cng)?\.Create|[\"']ECDH-ES(?:\+A\d{3}KW)?[\"']|" + _WEB + r"ECDH[\"']|\bECDH_compute_key\b"),
    ("exchange", "Diffie-Hellman", r"\bKeyAgreement\.getInstance\s*\(\s*\"DH\"|\bOpenSSL::PKey::DH\b|\bOPENSSL_KEYTYPE_DH\b|\bopenssl\s+dhparam\b|\bcreateDiffieHellman(?:Group)?\s*\(|\bdh\.generate_parameters\s*\(|[\"']DiffieHellman[\"']|\bDH_generate_key\b"),
    ("signature", "RSA", r"\basymmetric\.rsa\s+import\b[^\n]{0,200}\bgenerate_private_key\b|\bcreate(?:Sign|Verify)\s*\(\s*[\"']RSA-|\bRSA(?:CryptoServiceProvider|Cng|OpenSsl)\b|\bOPENSSL_KEYTYPE_RSA\b|"
                         r"\bOpenSSL::PKey::RSA\b|\brsa\.Sign(?:PKCS1v15|PSS)\s*\(|\bRsaKeyPair\b|\bRsa::generate\s*\(|\bRSAKey\.generate\s*\(|\bEVP_(?:PKEY_RSA|RSA_gen)\b|\bkSecAttrKeyTypeRSA\b|"
                         r"\bKEY_ALGORITHM_RSA\b|\bpki\.rsa\.generateKeyPair\s*\(|\bopenssl\s+genpkey\b[^\n]{0,80}\bRSA\b|"
                         r"\brsa\.generate_private_key\s*\(|\brsa\.GenerateKey\s*\(|\bRSA\.generate\s*\(|\bRsaPrivateKey::new\b|\bRSA\.Create\s*\(|\bRSA_generate_key(?:_ex)?\s*\(|"
                         r"generateKeyPair(?:Sync)?\s*\(\s*[\"']rsa(?:-pss)?[\"']|KeyPairGenerator\.getInstance\s*\(\s*\"RSA\"|[\"'](?:RS|PS)(?:256|384|512)[\"']|"
                         r"" + _WEB + r"RSA(?:SSA-PKCS1-v1_5|-PSS)[\"']|\"SHA\d{3}withRSA\"|\bssh-keygen\b[^\n]{0,80}-t\s+rsa\b|\bopenssl\s+genrsa\b|\brsa:(?:2048|3072|4096)\b"),
    ("signature", "ECDSA", r"\basymmetric\.ec\s+import\b[^\n]{0,200}\bgenerate_private_key\b|\bECDsa(?:Cng|OpenSsl)\b|\bOPENSSL_KEYTYPE_EC\b|\bOpenSSL::PKey::EC\b|\bP(?:256|384|521)\.Signing\b|"
                           r"\b(?:secp256k1|p256|p384|p521|secp\d{3}r1)\.sign(?:Async)?\s*\(|(?:require\s*\(\s*|\bfrom\s+)[\"']elliptic[\"']|\becdsa\.Sign(?:ASN1)?\s*\(|\bEcdsaKeyPair\b|\bEcKey::generate\s*\(|"
                           r"\bk256::ecdsa\b|\bECDSAKey\.generate\s*\(|\bEVP_(?:PKEY_EC|EC_gen)\b|\bkSecAttrKeyTypeEC\w*|\bKEY_ALGORITHM_EC\b|\bopenssl\s+genpkey\b[^\n]{0,80}\bEC\b|"
                           r"\bec\.generate_private_key\s*\(|\becdsa\.GenerateKey\s*\(|\bec\.ECDSA\s*\(|\bECC\.generate\s*\(|\bECDsa\.Create\s*\(|\bEC_KEY_new\w*\s*\(|"
                           r"generateKeyPair(?:Sync)?\s*\(\s*[\"']ec[\"']|KeyPairGenerator\.getInstance\s*\(\s*\"EC\"|[\"']ES(?:256K?|384|512)[\"']|" + _WEB + r"ECDSA[\"']|"
                           r"\"SHA\d{3}withECDSA\"|\bssh-keygen\b[^\n]{0,80}-t\s+ecdsa\b|\bopenssl\s+ecparam\b|\becdsa\.SigningKey\b|\bp256::ecdsa\b|\becrecover\s*\("),
    ("signature", "RSA or ECDSA", r"\bcreate(?:Sign|Verify)\s*\(\s*[\"'](?:SHA|sha)|\bopenssl_(?:sign|verify|pkey_new)\s*\(|\bEVP_DigestSign(?:Init)?\s*\(|\bSecKeyCreateSignature\s*\("),
    ("signature", "Ed25519", r"\bCurve25519\.Signing\b|\bed(?:25519|448)\.sign(?:Async)?\s*\(|\bed25519\.Sign\s*\(|\bEd25519KeyPair\b|\bEd25519Key\.generate\s*\(|\b(?:sodium_)?crypto_sign(?:_detached|_seed_keypair)?\s*\(|"
                             r"\bEVP_PKEY_ED(?:25519|448)\b|\bopenssl\s+genpkey\b[^\n]{0,80}[eE][dD](?:25519|448)\b|KeyPairGenerator\.getInstance\s*\(\s*\"Ed(?:DSA|25519|448)\"|"
                             r"\bEd25519PrivateKey\.generate|\bed25519\.GenerateKey\s*\(|\bed25519_dalek\b|\bnacl\.sign(?:ing)?\b|\bcrypto_sign_keypair\b|"
                             r"generateKeyPair(?:Sync)?\s*\(\s*[\"']ed(?:25519|448)[\"']|[\"']EdDSA[\"']|" + _WEB + r"Ed25519[\"']|\bssh-keygen\b[^\n]{0,80}-t\s+ed25519\b"),
    ("signature", "DSA", r"\bOpenSSL::PKey::DSA\b|\bDSACryptoServiceProvider\b|\bOPENSSL_KEYTYPE_DSA\b|\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(|generateKeyPair(?:Sync)?\s*\(\s*[\"']dsa[\"']"),
]
# A setting that names the algorithm of a key or a token: Terraform, cert-manager, JWT libraries, KMS.
ALGORITHM = lazy(r"(?mi)^[^\S\n]*(?:-[^\S\n]+)?[\"']?[\w.-]{0,40}(?:algorithms?|alg|key_?type|key_?spec|key_?alg)[\"']?[^\S\n]{0,40}[:=][^\S\n]{0,40}\[?[^\S\n]{0,4}[\"']?"
                 r"(RSA|ECDSA|ECC|EC|ED25519|EdDSA|X25519|RS\d{3}|PS\d{3}|ES\d{3}K?)(?=[\"'_,;\s\]-]|$)")
# Post-quantum groups exist in TLS 1.3 only: whatever stops at 1.2 cannot have one.
OLD_TLS = lazy(r"(?m)^[^\S\n]*ssl_protocols[^\S\n]+([^;\n]{3,200});|\b(?:max_?version|maxVersion|MaxVersion|maximum_version|ssl-max-ver|ssl_max_protocol_version)\b[\"']?[^\S\n]{0,10}[:=]?[^\S\n]{0,10}"
               r"[\"']?((?:ssl\.)?(?:tls\.)?(?:TLSVersion\.)?(?:VersionTLS1[012]|TLSv1(?:[._][012])?))(?![\w.])|\b(PROTOCOL_TLSv1(?:_[12])?)\b")
CURVES = lazy(r"\bCurvePreferences\s{0,9}[:=]\s{0,9}\[\]tls\.CurveID\s{0,9}\{([^}]{3,400})\}|\becdhCurve\s{0,9}:\s{0,9}[\"']([^\"'\n]{3,300})[\"']")
RULES = [(kind, name, lazy(p, re.I if kind == "ready" else 0)) for kind, name, p in _RULES]
# Settings that list the groups a server or client may use: vulnerable only when nothing in the list is post-quantum.
GROUPS = lazy(r"(?mi)^[^\S\n]*(ssl_ecdh_curve|SSLOpenSSLConfCmd[^\S\n]+(?:Curves|Groups)|KexAlgorithms|Groups|curves|ssl-default-(?:bind|server)-curves)"
              r"(?:[^\S\n]+|[^\S\n]*[=:][^\S\n]*)([^\n#;]{3,400})")
CLASSICAL_GROUP = lazy(r"x25519|secp\d{3}r1|prime256v1|\bP-(?:256|384|521)\b|nistp\d{3}|curve25519|diffie-hellman", re.I)

PEM = lazy(r"-----BEGIN ([A-Z0-9 ]{3,40})-----([A-Za-z0-9+/=\s]{40,20000})-----END ")
SSH_KEY = lazy(r"(?m)^(?:\S+[^\S\n]+)?(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp\d{3}|ssh-dss)[^\S\n]+AAAA")
SSH_NAMES = {"ssh-rsa": "RSA", "ssh-ed25519": "Ed25519", "ssh-dss": "DSA"}
# DER object identifiers of public keys.
OIDS = [(bytes.fromhex("06092a864886f70d010101"), "signature", "RSA"), (bytes.fromhex("06072a8648ce3d0201"), "signature", "ECDSA"),
        (bytes.fromhex("06032b6570"), "signature", "Ed25519"), (bytes.fromhex("06032b656e"), "exchange", "X25519"),
        *[(bytes.fromhex("0609608648016503040311")[:-1] + bytes([i]), "ready", "ML-DSA") for i in (17, 18, 19)],
        *[(bytes.fromhex("0609608648016503040311")[:-1] + bytes([i]), "ready", "SLH-DSA") for i in range(20, 32)],
        *[(bytes.fromhex("0609608648016503040401")[:-1] + bytes([i]), "ready", "ML-KEM") for i in (1, 2, 3)]]


def ssh_exchange(value: str, server: bool = False) -> bool | None:
    """Whether an OpenSSH KexAlgorithms value leaves the post-quantum exchange in use. None: the defaults decide, and they hold one.

    "+list" adds at the end of the defaults. "-list" takes away from them. "^list" goes in front, and the client's first choice that the
    server also knows is used, so there a classical name wins; in a server's file that order changes nothing."""
    value = value.strip().strip("\"'")
    sign, names = value[:1], [n.strip().lower() for n in value.lstrip("+-^").split(",") if n.strip()]
    if not names or sign == "+":
        return None
    if sign == "-":
        gone = [any(fnmatch.fnmatchcase(kex, n) for n in names) for kex in ("mlkem768x25519-sha256", "sntrup761x25519-sha512")]
        return False if all(gone) else None
    if sign == "^":
        return None if server else bool(PQ_NAME.search(names[0]))
    return any(PQ_NAME.search(n) for n in names)


def _pem(text: str):
    for m in PEM.finditer(text):
        label = m.group(1).strip()
        what = "certificate" if "CERTIFICATE" in label else "key"
        if label.startswith(("RSA ", "EC ", "DSA ")):
            yield m.start(), "signature", {"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA"}[label.split()[0]], what
            continue
        try:
            der = base64.b64decode(re.sub(r"\s+", "", m.group(2)))
        except (binascii.Error, ValueError):
            continue
        hit = next(((kind, name) for oid, kind, name in sorted(OIDS, key=lambda o: der.find(o[0]) if o[0] in der else 1 << 30) if oid in der), None)
        if hit:
            yield m.start(), hit[0], hit[1], what


def uses(text: str, rel: str) -> list[dict]:
    """The public-key algorithms one file relies on: kind, algorithm, line and evidence, one entry per algorithm and line."""
    suffix = Path(rel).suffix.lower()
    found: dict[tuple[int, str], dict] = {}
    line = line_finder(text)

    def add(pos: int, kind: str, name: str, evidence: str = "") -> None:
        ln = line(pos)
        found.setdefault((ln, name), {"kind": kind, "algorithm": name, "path": rel, "line": ln, "evidence": evidence or line_at(text, pos)})

    if "-----BEGIN " in text:
        for pos, kind, name, what in _pem(text):
            add(pos, kind, name, f"{name} {what}")
    for m in SSH_KEY.finditer(text):
        add(m.start(), "signature", SSH_NAMES.get(m.group(1), "ECDSA"), f"{m.group(1)} key")
    if suffix in KEYS:
        return list(found.values())
    lists: set[int] = set()  # lines that are judged as a whole: a name on one of them is not a use by itself
    for m in GROUPS.finditer(text) if suffix in CONFIG else ():
        value = m.group(2)
        if m.group(1).lower() == "kexalgorithms":
            lists.add(line(m.start()))
            state = ssh_exchange(value, server=Path(rel).name.lower().startswith("sshd"))
            if state is not None:
                add(m.start(), "ready" if state else "exchange", "hybrid key exchange" if state else "key exchange without a post-quantum group")
            continue
        if PQ_NAME.search(value):
            add(m.start(), "ready", "hybrid key exchange")
        elif CLASSICAL_GROUP.search(value):
            add(m.start(), "exchange", "key exchange without a post-quantum group")
    if suffix in CODE or suffix in CONFIG:
        for m in itertools.islice(ALGORITHM.finditer(text), 200):
            word = m.group(1).upper()
            kind = "exchange" if word == "X25519" else "signature"
            name = {"R": "RSA", "P": "RSA"}.get(word[0]) or ({"ED25519": "Ed25519", "EDDSA": "Ed25519", "X25519": "X25519"}.get(word) or "ECDSA")
            if not in_comment(text, m.start(1), rel):
                add(m.start(1), kind, name)
        for m in itertools.islice(OLD_TLS.finditer(text), 200):
            if not (m.group(1) and re.search(r"TLSv1\.3", m.group(1), re.I)) and not in_comment(text, m.start(), rel):
                add(m.start(), "exchange", "TLS 1.2 or older: no post-quantum key exchange")
        for m in itertools.islice(CURVES.finditer(text), 200):
            if not PQ_NAME.search(m.group(1) or m.group(2)) and "auto" != m.group(2) and not in_comment(text, m.start(), rel):
                add(m.start(), "exchange", "key exchange without a post-quantum group")
        for kind, name, rx in RULES:
            for n, m in enumerate(rx.finditer(text)):
                if n >= 200:
                    break
                if line(m.start()) not in lists and not in_comment(text, m.start(), rel):
                    add(m.start(), kind, name)
    return sorted(found.values(), key=lambda u: (u["line"], u["algorithm"]))


def _files(root: Path):
    if root.is_file():
        yield root, root.name
        return
    for folder, dirs, names in os.walk(root):  # does not follow links
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            if (Path(name).suffix.lower() in CODE | CONFIG | KEYS or pqversions.reads(name)) and not path.is_symlink():
                yield path, path.relative_to(root).as_posix()


def inventory(target: str | os.PathLike) -> dict:
    """Every use in a file or folder, the kinds in the order to work on them, and what was left unread."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(str(target))
    out, old, unread, texts = [], [], [], [0]

    def take(rel: str, size: int, data: bytes | None, err: OSError | None) -> None:
        if data is None:
            unread.append(rel)
            return
        texts[0] += 1
        progress.tell("read", texts[0])
        text = decode_bytes(data)
        if text:
            out.extend(uses(text, rel))
            line = line_finder(text)
            old.extend({"path": rel, "line": line(at), "why": why, "evidence": line_at(text, at)} for at, why in pqversions.outdated(text, rel) if not in_comment(text, at, rel))

    with Files(take) as reader:
        for n, (path, rel) in enumerate(_files(root)):
            if n >= MAX_FILES:
                unread.append(f"everything after {MAX_FILES} files")
                break
            try:
                size = path.stat().st_size
            except OSError:
                size = MAX_BYTES + 1
            if size > MAX_BYTES:
                unread.append(rel)
            else:
                reader.read(rel, str(path), size)
    read = texts[0]
    order = {"exchange": 0, "signature": 1, "ready": 2}
    out.sort(key=lambda u: (order[u["kind"]], u["algorithm"], u["path"], u["line"]))
    return {"target": str(target), "files": read, "unread": unread, "uses": out, "updates": old,
            "counts": {k: sum(1 for u in out if u["kind"] == k) for k in order},
            "deadlines": {"deprecated_after": 2030, "disallowed_after": 2035, "source": SOURCE}}


# CycloneDX names a cryptographic asset by what it does; only what the code shows for certain is filled in.
_ASSETS = {"RSA encryption": ("pke", ["encrypt", "decrypt"], None), "X25519": ("key-agree", ["keyderive"], "ECDH"), "ECDH": ("key-agree", ["keyderive"], "ECDH"),
           "Diffie-Hellman": ("key-agree", ["keyderive"], "FFDH"), "RSA": ("signature", ["sign", "verify"], None), "ECDSA": ("signature", ["sign", "verify"], "ECDSA"),
           "Ed25519": ("signature", ["sign", "verify"], "EdDSA"), "DSA": ("signature", ["sign", "verify"], "DSA"), "RSA or ECDSA": ("signature", ["sign", "verify"], None),
           "ML-KEM": ("kem", ["encapsulate", "decapsulate"], "ML-KEM"), "sntrup761": ("kem", ["encapsulate", "decapsulate"], None),
           "ML-DSA": ("signature", ["sign", "verify"], "ML-DSA"), "SLH-DSA": ("signature", ["sign", "verify"], "SLH-DSA")}
_LEVELS = {"512": 1, "768": 3, "1024": 5, "44": 2, "65": 3, "87": 5, "128": 1, "192": 3, "256": 5}  # NIST categories: FIPS 203, 204 and 205
_SET = lazy(r"(?i)ml[-_]?kem[-_]?(512|768|1024)|ml[-_]?dsa[-_]?(44|65|87)|slh[-_]?dsa[-_]?(?:sha2|shake)[-_]?(128|192|256)")


def cbom(result: dict) -> dict:
    """The inventory as a CycloneDX 1.7 bill of materials: one cryptographic asset per algorithm, with every place it was seen.
    There is no date or random number in it, so that the same project gives the same file."""
    from . import __version__

    groups: dict[tuple[str, str], list[dict]] = {}
    for use in result["uses"]:
        m = _SET.search(use["evidence"]) if use["kind"] == "ready" else None
        groups.setdefault((use["algorithm"], next((g for g in m.groups() if g), "") if m else ""), []).append(use)
    parts = []
    for (name, size), uses_ in sorted(groups.items()):
        if name in _ASSETS:
            primitive, functions, family = _ASSETS[name]
            algorithm = {"primitive": primitive, "cryptoFunctions": functions}
            if family:
                algorithm["algorithmFamily"] = family
            if size:
                algorithm["parameterSetIdentifier"] = size
            if uses_[0]["kind"] != "ready":
                algorithm["nistQuantumSecurityLevel"] = 0  # none of the categories is met
            elif size:
                algorithm["nistQuantumSecurityLevel"] = _LEVELS[size]
            crypto = {"assetType": "algorithm", "algorithmProperties": algorithm}
        else:
            ssh = all("ssh" in Path(u["path"]).name.lower() or re.match(r"\s*KexAlgorithms", u["evidence"], re.I) for u in uses_)
            crypto = {"assetType": "protocol", "protocolProperties": {"type": "ssh" if ssh else "tls"}}
        full = f"{name}-{size}" if size else name
        parts.append({"type": "cryptographic-asset", "bom-ref": "crypto/" + re.sub(r"[^a-z0-9]+", "-", full.lower()).strip("-"), "name": full, "cryptoProperties": crypto,
                      "evidence": {"occurrences": [{"location": u["path"], "line": u["line"]} for u in uses_]},
                      "properties": [{"name": "agent-white-hat:order", "value": {"exchange": "first", "signature": "second", "ready": "already post-quantum"}[uses_[0]["kind"]]}]})
    return {"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "agent-white-hat", "version": __version__}]},
                         "component": {"type": "application", "name": Path(result["target"]).resolve().name or "project"}},
            "components": parts}


TEXT = {
    "en": {"exchange": "Move first: key exchange and encryption (recorded today, readable later)",
           "signature": "Move next: signatures, keys and certificates", "ready": "Already post-quantum",
           "updates": "Update: too old to agree on keys in a post-quantum way by itself",
           "none": "No public-key cryptography found in {files} files. This list knows the calls of common libraries and server settings (OpenSSL, Web Crypto, Node, Python "
                   "cryptography, Go, Java, .NET, PHP, Ruby, Swift, Rust, libsodium, JWT, SSH, nginx, Terraform); a wrapper of your own or a rarer library is not on it. "
                   "TLS, SSH and libraries do their own; check their versions.",
           "head": "{target}: {files} files read. A large quantum computer would break {n} uses of cryptography; {ready} are post-quantum already.",
           "tail": "This is an inventory, not a list of holes: no machine that breaks these exists today. NIST deprecates them after 2030 and "
                   "disallows them after 2035 ({source}). For key exchange, prefer X25519MLKEM768 (TLS 1.3) and mlkem768x25519-sha256 (SSH).",
           "more": "  and {n} more (--json lists them all)", "unread": "Not read: {what}"},
    "ko": {"exchange": "먼저 바꿀 것: 키 교환과 암호화 (오늘 녹음해 두면 나중에 풀 수 있습니다)",
           "signature": "다음에 바꿀 것: 서명, 키, 인증서", "ready": "이미 양자내성",
           "updates": "업데이트할 것: 너무 오래되어 양자내성 키 교환을 스스로 하지 못합니다",
           "none": "파일 {files}개에서 공개키 암호를 찾지 못했습니다. 이 목록은 널리 쓰는 라이브러리와 서버 설정(OpenSSL, Web Crypto, Node, Python cryptography, Go, "
                   "Java, .NET, PHP, Ruby, Swift, Rust, libsodium, JWT, SSH, nginx, Terraform)의 호출만 압니다. 직접 만든 래퍼나 드문 라이브러리는 찾지 못합니다. "
                   "TLS, SSH, 라이브러리가 쓰는 암호는 각 버전을 확인하세요.",
           "head": "{target}: 파일 {files}개를 읽었습니다. 큰 양자컴퓨터가 깰 수 있는 곳 {n}곳, 이미 양자내성인 곳 {ready}곳입니다.",
           "tail": "지금 뚫린 구멍이 아니라 준비 목록입니다. 이 암호를 깨는 기계는 아직 없습니다. NIST는 2030년 이후 사용 자제, 2035년 이후 사용 금지로 "
                   "정했습니다({source}). 키 교환은 X25519MLKEM768(TLS 1.3)과 mlkem768x25519-sha256(SSH)을 권합니다.",
           "more": "  그리고 {n}곳 더 (--json이 모두 보여 줍니다)", "unread": "읽지 못함: {what}"},
}


def render(result: dict, lang: str = "en", limit: int = 12, look=None) -> str:
    from .screen import Look, at_home

    look, t = look or Look(), TEXT.get(lang, TEXT["en"])
    counts, uses = result["counts"], result["uses"]

    def listed(head: str, rows: list[dict], said) -> list[str]:
        if not rows:
            return []
        lines = ["", *look.flow([("strong", head)]), ""]
        for u in rows[:limit]:
            lines += look.flow([("strong", f"{shown(u['path'])}:{u['line']}"), ("", said(u))], "  ", "      ")
            if u.get("evidence"):
                lines += look.code(shown(u["evidence"][:200]), "      " + look.ink("quiet", "│") + " ", "quiet", most=2)
        return lines + ([look.ink("quiet", t["more"].format(n=len(rows) - limit))] if len(rows) > limit else [])

    updates = listed(t["updates"], [dict(u, evidence="") for u in result["updates"]], lambda u: shown(u["why"]))
    if not uses:
        lines = look.flow(t["none"].format(files=result["files"])) + updates
    else:
        lines = look.flow(t["head"].format(target=shown(at_home(result["target"])), files=result["files"], n=counts["exchange"] + counts["signature"], ready=counts["ready"]))
        for kind in ("exchange", "signature", "ready"):
            lines += listed(t[kind], [u for u in uses if u["kind"] == kind], lambda u: u["algorithm"])
            lines += updates if kind == "exchange" else []
        lines += ["", *look.flow(t["tail"].format(source=result["deadlines"]["source"]))]
    if result["unread"]:
        lines += look.flow(t["unread"].format(what=", ".join(shown(u) for u in result["unread"][:5]) + (" ..." if len(result["unread"]) > 5 else "")))
    return "\n".join(lines)
