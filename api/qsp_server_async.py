# MIT License © 2025 Motohiro Suzuki
"""
Stage143: QSP Async Server

- Accepts TCP client
- Reads HANDSHAKE frame
- Verifies signature using SignatureEngine (REAL / STUB)
- Replies OK or ERROR, then closes (fail-fast)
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


class QSPServerAsync:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.log = logging.getLogger(__name__)
        self._server: Optional[asyncio.base_events.Server] = None

        # Stage143: direct SignatureEngine usage
        self.sig_engine = SignatureEngine()

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        addrs = ", ".join(str(sock.getsockname()) for sock in (self._server.sockets or []))
        self.log.info(f"[SERVER] listening on {addrs}")
        async with self._server:
            await self._server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        self.log.info(f"[SERVER] connected: {peer}")

        try:
            hdr, payload = await self._read_frame(reader)

            if hdr.frame_type != QSPFrameType.HANDSHAKE:
                self.log.error("[SERVER] invalid first frame (must be HANDSHAKE)")
                await self._send_error(writer, b"invalid first frame")
                return

            ok, reason = self._verify_handshake_payload(payload)
            if not ok:
                self.log.error(f"[SERVER] handshake verify failed: {reason}")
                await self._send_error(writer, f"verify failed: {reason}".encode("utf-8"))
                return

            self.log.info("[SERVER] handshake verified")
            await self._send_ok(writer, b"OK")

        except asyncio.IncompleteReadError:
            self.log.warning(f"[SERVER] client disconnected early: {peer}")
        except Exception as e:
            self.log.exception(f"[SERVER] error: {e}")
            try:
                await self._send_error(writer, b"server exception")
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            self.log.info(f"[SERVER] closed: {peer}")

    async def _read_frame(self, reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes]:
        hdr_bytes = await reader.readexactly(QSPFrameHeader.BYTES)
        hdr = QSPFrameHeader.from_bytes(hdr_bytes)
        payload = b""
        if hdr.payload_len > 0:
            payload = await reader.readexactly(hdr.payload_len)
        return hdr, payload

    async def _send_ok(self, writer: asyncio.StreamWriter, payload: bytes) -> None:
        writer.write(encode_frame(QSPFrameType.OK, payload))
        await writer.drain()

    async def _send_error(self, writer: asyncio.StreamWriter, payload: bytes) -> None:
        writer.write(encode_frame(QSPFrameType.ERROR, payload))
        await writer.drain()

    def _verify_handshake_payload(self, payload: bytes) -> Tuple[bool, str]:
        """
        Payload format (same as client):
        - 2 bytes pk_len
        - pk (pk_len)
        - 4 bytes sig_len
        - sig (sig_len)
        - msg (rest)
        """
        try:
            if len(payload) < 2 + 4:
                return False, "payload too short"

            pk_len = int.from_bytes(payload[0:2], "big")
            off = 2

            if len(payload) < off + pk_len + 4:
                return False, "pk truncated"
            pk = payload[off:off + pk_len]
            off += pk_len

            sig_len = int.from_bytes(payload[off:off + 4], "big")
            off += 4

            if len(payload) < off + sig_len:
                return False, "sig truncated"
            sig = payload[off:off + sig_len]
            off += sig_len

            msg = payload[off:]
            if not msg:
                return False, "empty msg"

            verified = self.sig_engine.verify(msg, sig, pk)
            return (verified, "ok" if verified else "bad signature")

        except Exception as e:
            return False, f"exception: {e}"
