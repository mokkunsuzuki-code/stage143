# MIT License © 2025 Motohiro Suzuki
"""
Stage143: QSP Async Client

- Connects to server
- Sends HANDSHAKE frame
- Uses SPHINCS+ SignatureEngine (REAL / STUB)
- Reads OK / ERROR response
"""

from __future__ import annotations

import asyncio
import logging
from typing import Optional, Tuple

from qsp_core.sig_engine import SignatureEngine
from transport.message_frame import (
    QSPFrameHeader,
    QSPFrameType,
    encode_frame,
)


class QSPClientAsync:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.log = logging.getLogger(__name__)

        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

        # Stage143: direct SignatureEngine usage
        self.sig_engine = SignatureEngine()

    async def connect(self) -> None:
        self.log.info("[CLIENT] connecting...")
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        await self._send_handshake()
        await self._recv_response()

    async def close(self) -> None:
        if self.writer:
            self.writer.close()
            await self.writer.wait_closed()
            self.log.info("[CLIENT] closed")

    async def _send_handshake(self) -> None:
        assert self.writer is not None

        pk, sk = self.sig_engine.generate_keypair()
        msg = b"hello stage143"
        sig = self.sig_engine.sign(msg, sk)

        payload = (
            len(pk).to_bytes(2, "big") +
            pk +
            len(sig).to_bytes(4, "big") +
            sig +
            msg
        )

        self.writer.write(encode_frame(QSPFrameType.HANDSHAKE, payload))
        await self.writer.drain()
        self.log.info("[CLIENT] handshake sent")

    async def _recv_response(self) -> None:
        assert self.reader is not None

        hdr, payload = await self._read_frame(self.reader)

        if hdr.frame_type == QSPFrameType.OK:
            self.log.info(f"[CLIENT] server OK: {payload!r}")
        elif hdr.frame_type == QSPFrameType.ERROR:
            self.log.error(f"[CLIENT] server ERROR: {payload!r}")
        else:
            self.log.warning(f"[CLIENT] unknown frame: {hdr.frame_type} payload={payload!r}")

    async def _read_frame(self, reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes]:
        hdr_bytes = await reader.readexactly(QSPFrameHeader.BYTES)
        hdr = QSPFrameHeader.from_bytes(hdr_bytes)
        payload = b""
        if hdr.payload_len > 0:
            payload = await reader.readexactly(hdr.payload_len)
        return hdr, payload
