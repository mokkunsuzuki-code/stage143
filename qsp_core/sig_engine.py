# MIT License © 2025 Motohiro Suzuki
"""
Stage142/143
SignatureEngine with REAL / STUB switch

REAL backend uses PQClean dylib (crypto_sign / crypto_sign_open style).
We provide detached-style interface:
  - generate_keypair() -> (pk, sk)
  - sign(msg, sk) -> sig
  - verify(msg, sig, pk) -> bool

Env:
  QSP_SIGNATURE_BACKEND = "real" | "stub"
  QSP_SPHINCS_DYLIB     = path to libpqclean_sphincs.dylib
  QSP_PQCLEAN_SCHEME    = e.g. "sphincs-sha2-256f-simple"
  QSP_PQCLEAN_IMPL      = e.g. "clean"
"""

from __future__ import annotations

import os
from typing import Tuple

from qsp_core.signature_policy import SignatureBackend, get_signature_backend
from qsp_core.dylib_loader import PQCleanSphincsLib


# --- SPHINCS+-sha2-256f-simple (PQClean) sizes ---
PK_BYTES = 64
SK_BYTES = 128
SIG_MAX_BYTES = 49856


class SignatureEngine:
    def __init__(self) -> None:
        self.backend = get_signature_backend()
        self.lib: PQCleanSphincsLib | None = None

        if self.backend == SignatureBackend.REAL:
            dylib_path = os.getenv("QSP_SPHINCS_DYLIB", "").strip()
            if not dylib_path:
                raise RuntimeError(
                    "QSP_SPHINCS_DYLIB is not set. Example:\n"
                    "  export QSP_SPHINCS_DYLIB=~/work/pqclean_build_sphincs/out/libpqclean_sphincs.dylib"
                )
            # ✅ dylib_loader 側の仕様に合わせて、必ず引数で渡す
            self.lib = PQCleanSphincsLib(dylib_path)

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        if self.backend == SignatureBackend.STUB:
            pk = b"\x11" * PK_BYTES
            sk = b"\x22" * SK_BYTES
            return pk, sk

        assert self.lib is not None
        # dylib_loader のラッパが「bytesを返す」想定
        pk, sk = self.lib.crypto_sign_keypair()
        return pk, sk

    def sign(self, msg: bytes, sk: bytes) -> bytes:
        if self.backend == SignatureBackend.STUB:
            return (b"STUB:" + msg)[:128]

        assert self.lib is not None
        sig = self.lib.crypto_sign_signature(msg, sk)
        return sig

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        if self.backend == SignatureBackend.STUB:
            return sig.startswith(b"STUB:")

        assert self.lib is not None
        return self.lib.crypto_sign_verify(msg, sig, pk)
