# MIT License © 2025 Motohiro Suzuki
"""
Stage143 Transport: Message Frame

Frame format (simple & robust for Stage143):

Header (fixed 5 bytes):
- 1 byte  : frame_type (uint8)
- 4 bytes : payload_len (uint32, big-endian)

Then:
- payload (payload_len bytes)

This file provides:
- QSPFrameType
- QSPFrameHeader (with BYTES, to_bytes, from_bytes)
- encode_frame / decode_frame
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Tuple


class QSPFrameType(IntEnum):
    HANDSHAKE = 1
    OK = 2
    ERROR = 3
    DATA = 4


@dataclass(frozen=True)
class QSPFrameHeader:
    frame_type: QSPFrameType
    payload_len: int

    # fixed header size (1 + 4)
    BYTES: int = 5

    def to_bytes(self) -> bytes:
        ft = int(self.frame_type) & 0xFF
        if self.payload_len < 0:
            raise ValueError("payload_len must be >= 0")
        if self.payload_len > 0xFFFFFFFF:
            raise ValueError("payload_len too large")
        return bytes([ft]) + int(self.payload_len).to_bytes(4, "big")

    @staticmethod
    def from_bytes(b: bytes) -> "QSPFrameHeader":
        if len(b) != QSPFrameHeader.BYTES:
            raise ValueError(f"header must be {QSPFrameHeader.BYTES} bytes, got {len(b)}")
        ft = QSPFrameType(b[0])
        payload_len = int.from_bytes(b[1:5], "big")
        return QSPFrameHeader(frame_type=ft, payload_len=payload_len)


def encode_frame(frame_type: QSPFrameType, payload: bytes) -> bytes:
    hdr = QSPFrameHeader(frame_type=frame_type, payload_len=len(payload))
    return hdr.to_bytes() + payload


def decode_frame(data: bytes) -> Tuple[QSPFrameHeader, bytes]:
    if len(data) < QSPFrameHeader.BYTES:
        raise ValueError("data too short for header")
    hdr = QSPFrameHeader.from_bytes(data[:QSPFrameHeader.BYTES])
    if len(data) != QSPFrameHeader.BYTES + hdr.payload_len:
        raise ValueError("data length mismatch")
    payload = data[QSPFrameHeader.BYTES:]
    return hdr, payload
