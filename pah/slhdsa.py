"""SLH-DSA-SHA2-128s signatures (FIPS 205) in pure Python: the part of a shield bundle's signature that a quantum
computer cannot forge.

Ed25519 falls to Shor's algorithm. SLH-DSA rests only on SHA-256, for which the best known quantum attack (Grover) at
most halves the security level in bits, so it needs nothing but hashlib. The parameter set is the smallest one: keys of 32
bytes, signatures of 7,856. Verifying takes about 2,000 hashes; signing takes about two million (a few seconds in
Python), which a publisher does once per bundle. Like pah/ed25519.py, signing is not written to resist timing attacks:
sign on a machine only you use.

Section and algorithm numbers refer to FIPS 205 (August 2024).
"""
from __future__ import annotations

import hashlib
import hmac
import os

NAME = "slh-dsa-sha2-128s"
N, H, D, HP, A, K = 16, 63, 7, 9, 12, 14  # table 2; HP is h', the height of one XMSS tree
LEN = 35  # WOTS+ chains: 32 for the message, 3 for its checksum
W = 16
PUBLIC_BYTES, SECRET_BYTES, SIG_BYTES = 2 * N, 4 * N, N * (1 + K * (1 + A) + H + D * LEN)
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class _Hash:
    """F, H, T and PRF of section 11.2.1: SHA-256 over the padded public seed, a 22-byte address and the input."""

    def __init__(self, pk_seed: bytes):
        self._base = hashlib.sha256(pk_seed + bytes(64 - N))  # one full block, so it is hashed once

    def __call__(self, address: bytes, data: bytes) -> bytes:
        h = self._base.copy()
        h.update(address + data)
        return h.digest()[:N]


def _adrs(layer: int, tree: int, kind: int, a: int = 0, b: int = 0, c: int = 0) -> bytes:
    """A compressed address (section 11.2): layer, tree, type and three words whose meaning depends on the type."""
    return bytes((layer,)) + tree.to_bytes(8, "big") + bytes((kind,)) + ((a << 64) | (b << 32) | c).to_bytes(12, "big")


def _digits(data: bytes, bits: int, count: int) -> list[int]:
    """Algorithm 4: the first count groups of `bits` bits."""
    value, total = int.from_bytes(data, "big"), len(data) * 8
    return [(value >> (total - bits * (i + 1))) & ((1 << bits) - 1) for i in range(count)]


def _wots_digits(message: bytes) -> list[int]:
    digits = _digits(message, 4, 2 * N)
    checksum = sum(W - 1 - d for d in digits) << 4
    return digits + _digits(checksum.to_bytes(2, "big"), 4, 3)


def _chain(h: _Hash, value: bytes, start: int, steps: int, layer: int, tree: int, leaf: int, chain: int) -> bytes:
    prefix = _adrs(layer, tree, WOTS_HASH, leaf, chain)[:-4]
    for i in range(start, start + steps):
        value = h(prefix + i.to_bytes(4, "big"), value)
    return value


def _wots_secret(h: _Hash, sk_seed: bytes, layer: int, tree: int, leaf: int, chain: int) -> bytes:
    return h(_adrs(layer, tree, WOTS_PRF, leaf, chain), sk_seed)


def _wots_public(h: _Hash, sk_seed: bytes, layer: int, tree: int, leaf: int) -> bytes:
    """Algorithm 6, and the leaf of an XMSS tree."""
    ends = [_chain(h, _wots_secret(h, sk_seed, layer, tree, leaf, i), 0, W - 1, layer, tree, leaf, i) for i in range(LEN)]
    return h(_adrs(layer, tree, WOTS_PK, leaf), b"".join(ends))


def _tree(leaves: list[bytes], index: int, join) -> tuple[bytes, list[bytes]]:
    """The root over the leaves and the authentication path of leaf `index`; join(height, i, left + right) hashes."""
    path, height = [], 0
    while len(leaves) > 1:
        path.append(leaves[index ^ 1])
        height, index = height + 1, index >> 1
        leaves = [join(height, i, leaves[2 * i] + leaves[2 * i + 1]) for i in range(len(leaves) // 2)]
    return leaves[0], path


def _climb(node: bytes, index: int, path: list[bytes], join) -> bytes:
    """The root that a leaf and its authentication path lead to."""
    for height, sibling in enumerate(path, 1):
        pair = sibling + node if index & 1 else node + sibling
        index >>= 1
        node = join(height, index, pair)
    return node


def _split(data: bytes) -> list[bytes]:
    return [data[i:i + N] for i in range(0, len(data), N)]


def _xmss_join(h: _Hash, layer: int, tree: int):
    return lambda height, i, pair: h(_adrs(layer, tree, TREE, 0, height, i), pair)


def _fors_join(h: _Hash, tree: int, leaf: int, which: int):
    """Nodes of the k FORS trees are numbered through: tree `which` starts at which * 2^(a - height)."""
    return lambda height, i, pair: h(_adrs(0, tree, FORS_TREE, leaf, height, (which << (A - height)) + i), pair)


def _targets(r: bytes, pk: bytes, message: bytes) -> tuple[list[int], int, int]:
    """H_msg and the split of algorithm 19: the FORS leaves, the bottom tree and the leaf in it."""
    inner = hashlib.sha256(r + pk + message).digest()
    digest = hashlib.sha256(r + pk[:N] + inner + bytes(4)).digest()[:30]  # MGF1 with one block
    md, tree, leaf = digest[:21], digest[21:28], digest[28:30]
    return _digits(md, A, K), int.from_bytes(tree, "big") % (1 << (H - HP)), int.from_bytes(leaf, "big") % (1 << HP)


def _wrap(message: bytes, context: bytes) -> bytes:
    if len(context) > 255:
        raise ValueError("the context is longer than 255 bytes")
    return bytes((0, len(context))) + context + message


def keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """(secret, public). The secret is SK.seed, SK.prf, PK.seed, PK.root; the public key is its second half."""
    seed = os.urandom(3 * N) if seed is None else seed
    if len(seed) != 3 * N:
        raise ValueError(f"the seed must be {3 * N} bytes")
    h = _Hash(seed[2 * N:])
    leaves = [_wots_public(h, seed[:N], D - 1, 0, i) for i in range(1 << HP)]
    root, _ = _tree(leaves, 0, _xmss_join(h, D - 1, 0))
    return seed + root, seed[2 * N:] + root


def sign(secret: bytes, message: bytes, context: bytes = b"", randomizer: bytes | None = None) -> bytes:
    """Algorithms 19 and 22. Without a randomizer this is the deterministic variant."""
    if len(secret) != SECRET_BYTES:
        raise ValueError(f"the secret key must be {SECRET_BYTES} bytes")
    sk_seed, sk_prf, pk = secret[:N], secret[N:2 * N], secret[2 * N:]
    message = _wrap(message, context)
    h = _Hash(pk[:N])
    r = hmac.new(sk_prf, (randomizer or pk[:N]) + message, hashlib.sha256).digest()[:N]
    picks, tree, leaf = _targets(r, pk, message)
    out, roots = [r], []
    for which, pick in enumerate(picks):
        base = which << A
        secrets = [h(_adrs(0, tree, FORS_PRF, leaf, 0, base + i), sk_seed) for i in range(1 << A)]
        leaves = [h(_adrs(0, tree, FORS_TREE, leaf, 0, base + i), s) for i, s in enumerate(secrets)]
        root, path = _tree(leaves, pick, _fors_join(h, tree, leaf, which))
        roots.append(root)
        out += [secrets[pick], *path]
    node = h(_adrs(0, tree, FORS_ROOTS, leaf), b"".join(roots))
    for layer in range(D):
        for i, digit in enumerate(_wots_digits(node)):
            out.append(_chain(h, _wots_secret(h, sk_seed, layer, tree, leaf, i), 0, digit, layer, tree, leaf, i))
        leaves = [_wots_public(h, sk_seed, layer, tree, i) for i in range(1 << HP)]
        node, path = _tree(leaves, leaf, _xmss_join(h, layer, tree))
        out += path
        tree, leaf = tree >> HP, tree & ((1 << HP) - 1)
    return b"".join(out)


def verify(public: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
    """Algorithms 20 and 24."""
    if len(public) != PUBLIC_BYTES or len(signature) != SIG_BYTES or len(context) > 255:
        return False
    h = _Hash(public[:N])
    parts = _split(signature)
    picks, tree, leaf = _targets(parts[0], public, _wrap(message, context))
    at, roots = 1, []
    for which, pick in enumerate(picks):
        node = h(_adrs(0, tree, FORS_TREE, leaf, 0, (which << A) + pick), parts[at])
        roots.append(_climb(node, pick, parts[at + 1:at + 1 + A], _fors_join(h, tree, leaf, which)))
        at += 1 + A
    node = h(_adrs(0, tree, FORS_ROOTS, leaf), b"".join(roots))
    for layer in range(D):
        ends = [_chain(h, parts[at + i], digit, W - 1 - digit, layer, tree, leaf, i)
                for i, digit in enumerate(_wots_digits(node))]
        node = h(_adrs(layer, tree, WOTS_PK, leaf), b"".join(ends))
        node = _climb(node, leaf, parts[at + LEN:at + LEN + HP], _xmss_join(h, layer, tree))
        at += LEN + HP
        tree, leaf = tree >> HP, tree & ((1 << HP) - 1)
    return hmac.compare_digest(node, public[N:])
