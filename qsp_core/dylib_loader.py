# MIT License © 2025 Motohiro Suzuki
"""
PQClean SPHINCS+ dylib loader
Detached-style wrapper over PQClean buffer-based API
"""

from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass
from typing import Tuple


def _normalize_scheme_for_pqclean(s: str) -> str:
    return s.replace("-", "").upper()


def _normalize_impl_for_pqclean(i: str) -> str:
    return i.upper()


@dataclass
class PQCleanSymbols:
    keypair: str
    signature: str
    verify: str


class PQCleanSphincsLib:
    def __init__(self, dylib_path: str):
        if not os.path.exists(dylib_path):
            raise FileNotFoundError(dylib_path)

        self.dylib_path = dylib_path
        self.lib = ctypes.CDLL(dylib_path)

        scheme = os.getenv("QSP_PQCLEAN_SCHEME", "sphincs-sha2-256f-simple")
        impl = os.getenv("QSP_PQCLEAN_IMPL", "clean")

        self.symbols = self._resolve_symbols(scheme, impl)

        # ---- bind functions ----
        self._bind_keypair()
        self._bind_sign()
        self._bind_verify()

    # ---------------- internal ----------------

    def _resolve_symbols(self, scheme: str, impl: str) -> PQCleanSymbols:
        prefix = f"PQCLEAN_{_normalize_scheme_for_pqclean(scheme)}_{_normalize_impl_for_pqclean(impl)}_"

        return PQCleanSymbols(
            keypair=prefix + "crypto_sign_keypair",
            signature=prefix + "crypto_sign_signature",
            verify=prefix + "crypto_sign_verify",
        )

    def _bind_keypair(self):
        fn = getattr(self.lib, self.symbols.keypair)
        fn.argtypes = [
            ctypes.c_void_p,  # pk
            ctypes.c_void_p,  # sk
        ]
        fn.restype = ctypes.c_int
        self._crypto_sign_keypair = fn

    def _bind_sign(self):
        fn = getattr(self.lib, self.symbols.signature)
        fn.argtypes = [
            ctypes.c_void_p,        # sig
            ctypes.POINTER(ctypes.c_size_t),  # siglen
            ctypes.c_void_p,        # msg
            ctypes.c_size_t,        # msglen
            ctypes.c_void_p,        # sk
        ]
        fn.restype = ctypes.c_int
        self._crypto_sign_signature = fn

    def _bind_verify(self):
        fn = getattr(self.lib, self.symbols.verify)
        fn.argtypes = [
            ctypes.c_void_p,  # sig
            ctypes.c_size_t,  # siglen
            ctypes.c_void_p,  # msg
            ctypes.c_size_t,  # msglen
            ctypes.c_void_p,  # pk
        ]
        fn.restype = ctypes.c_int
        self._crypto_sign_verify = fn

    # ---------------- public API (detached style) ----------------

    def crypto_sign_keypair(self) -> Tuple[bytes, bytes]:
        pk = ctypes.create_string_buffer(64)
        sk = ctypes.create_string_buffer(128)

        ret = self._crypto_sign_keypair(pk, sk)
        if ret != 0:
            raise RuntimeError("crypto_sign_keypair failed")

        return pk.raw, sk.raw

    def crypto_sign_signature(self, msg: bytes, sk: bytes) -> bytes:
        sig = ctypes.create_string_buffer(50000)
        siglen = ctypes.c_size_t()

        ret = self._crypto_sign_signature(
            sig,
            ctypes.byref(siglen),
            msg,
            len(msg),
            sk,
        )
        if ret != 0:
            raise RuntimeError("crypto_sign_signature failed")

        return sig.raw[: siglen.value]

    def crypto_sign_verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        ret = self._crypto_sign_verify(
            sig,
            len(sig),
            msg,
            len(msg),
            pk,
        )
        return ret == 0
