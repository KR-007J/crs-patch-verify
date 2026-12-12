# SPDX-License-Identifier: MIT
"""Deterministic PoV boundary & structural mutator for patch verification."""

from __future__ import annotations

import hashlib
import struct

_INT32_BOUNDARIES = (0, 1, 2, 16, 64, 127, 128, 255, 256, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF)


def generate_pov_variants(pov: bytes, max_variants: int = 48) -> list[tuple[str, bytes]]:
    """Generate deterministic boundary/length/split variants around a trigger PoV."""
    if not pov:
        return [("empty", b"")]

    seen: set[bytes] = {pov}
    variants: list[tuple[str, bytes]] = []

    def _add(label: str, data: bytes) -> None:
        if len(variants) >= max_variants or data in seen:
            return
        seen.add(data)
        variants.append((label, data))

    # 1. Integer boundary mutations at 4-byte offsets (both LE and BE).
    for off in range(0, min(len(pov) - 3, 24), 4):
        orig_le = struct.unpack_from("<I", pov, off)[0]
        for cand in (orig_le - 1, orig_le + 1, *_INT32_BOUNDARIES):
            val = cand & 0xFFFFFFFF
            buf = bytearray(pov)
            struct.pack_into("<I", buf, off, val)
            _add(f"u32le@{off}={val}", bytes(buf))

            buf_be = bytearray(pov)
            struct.pack_into(">I", buf_be, off, val)
            _add(f"u32be@{off}={val}", bytes(buf_be))

    # 2. Byte-level boundary flips across the first 16 bytes.
    for idx in range(min(len(pov), 16)):
        for byte_val in (0x00, 0x01, 0x7F, 0x80, 0xFF, (pov[idx] + 1) & 0xFF):
            buf = bytearray(pov)
            buf[idx] = byte_val
            _add(f"u8@{idx}=0x{byte_val:02x}", bytes(buf))

    # 3. Truncation and extension perturbations.
    for delta in (1, 2, 4, 8):
        if len(pov) > delta:
            _add(f"trunc-{delta}", pov[:-delta])
        _add(f"ext+{delta}", pov + (b"A" * delta))
        _add(f"ext0+{delta}", pov + (b"\x00" * delta))

    # 4. Prefix-preserving zero-extension for header-length-coupled inputs.
    if len(pov) >= 8:
        new_body_len = len(pov) - 8 + 16
        buf = bytearray(pov) + (b"B" * 16)
        struct.pack_into("<I", buf, 0, new_body_len)
        _add("coupled_len+16", bytes(buf))

    return variants[:max_variants]


def input_digest(data: bytes) -> str:
    """Return short SHA-256 hex digest for artifact tracking."""
    return hashlib.sha256(data).hexdigest()[:16]
