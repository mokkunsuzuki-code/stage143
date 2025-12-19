# MIT License © 2025 Motohiro Suzuki
"""
Stage142/143
Signature backend policy

env:
- QSP_SIGNATURE_BACKEND = "stub" | "real"
- QSP_SPHINCS_DYLIB     = path to libpqclean_sphincs.dylib
"""

from __future__ import annotations

from enum import Enum
import os


class SignatureBackend(str, Enum):
    STUB = "stub"
    REAL = "real"


def get_signature_backend() -> SignatureBackend:
    val = os.environ.get("QSP_SIGNATURE_BACKEND", "stub").strip().lower()
    return SignatureBackend.REAL if val == "real" else SignatureBackend.STUB
