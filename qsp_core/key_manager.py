# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
import hmac
import hashlib


class KeyManager:
    """
    Stage142: Key material holder.

    Goal:
    - Provide a stable "shared_key: bytes" attribute used by sig_engine (HMAC / SPHINCS stub/real).
    - Keep compatibility with older stages by also exposing common aliases.

    How it works:
    - master_key (32 bytes) + session_id (16 bytes) -> HKDF-like derive to shared_key (32 bytes)
    """

    def __init__(self, master_key: bytes, session_id: bytes) -> None:
        if not isinstance(master_key, (bytes, bytearray)):
            raise TypeError("master_key must be bytes")
        if not isinstance(session_id, (bytes, bytearray)):
            raise TypeError("session_id must be bytes")
        if len(session_id) < 8:
            raise ValueError("session_id too short")
        if len(master_key) < 16:
            raise ValueError("master_key too short")

        self._master_key = bytes(master_key)
        self._session_id = bytes(session_id)

        # derive once (stable per session)
        self._shared_key = self._hkdf_sha256(
            ikm=self._master_key,
            salt=b"QSP_STAGE142_SALT",
            info=b"QSP_STAGE142_SHARED_KEY:" + self._session_id,
            length=32,
        )

    @staticmethod
    def demo_initial_key() -> bytes:
        """
        Demo master key source.
        - If QSP_DEMO_KEY_HEX is provided, use it (hex string).
        - Otherwise use a deterministic default (32 bytes).
        """
        raw = os.getenv("QSP_DEMO_KEY_HEX", "").strip()
        if raw:
            try:
                b = bytes.fromhex(raw)
            except Exception as e:
                raise ValueError(f"bad QSP_DEMO_KEY_HEX: {e}")
            if len(b) < 16:
                raise ValueError("QSP_DEMO_KEY_HEX too short (need >=16 bytes)")
            return b
        return b"\x11" * 32

    @property
    def session_id(self) -> bytes:
        return self._session_id

    # ✅ Stage142 が参照する本命名
    @property
    def shared_key(self) -> bytes:
        return self._shared_key

    # ✅ 旧コード互換の別名（あっても害なし）
    @property
    def key(self) -> bytes:
        return self._shared_key

    @property
    def session_key(self) -> bytes:
        return self._shared_key

    @staticmethod
    def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
        """
        Minimal HKDF(SHA-256) implementation (RFC5869 style).
        """
        if length <= 0:
            raise ValueError("length must be > 0")

        # Extract
        prk = hmac.new(salt, ikm, hashlib.sha256).digest()

        # Expand
        okm = b""
        t = b""
        counter = 1
        while len(okm) < length:
            t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
            okm += t
            counter += 1
            if counter > 255:
                raise ValueError("hkdf counter overflow")

        return okm[:length]
