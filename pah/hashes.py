"""sha256 for names and short texts, from the part that is built into Python. hashlib brings OpenSSL along whatever it is asked for, and the
5 ms that takes are a good part of what the guard's hook needs for a step. Whole files are still hashed with hashlib, which is faster at that."""
from __future__ import annotations

import sys

try:  # asked for by the name this version has: a module that is not there would be looked for everywhere
    if sys.version_info >= (3, 12):
        from _sha2 import sha256
    else:
        from _sha256 import sha256
except ImportError:  # a Python built without it
    from hashlib import sha256

__all__ = ["sha256"]
