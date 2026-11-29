"""Deterministic synthetic module images for tests and the demo."""

from __future__ import annotations

import hashlib

from .packer import PAGE


def synth_module(page_count: int, seed: bytes) -> bytes:
    """Page-aligned pseudo-random image, reproducible from ``seed``.

    Every page is derived independently, so pages never repeat and the
    image behaves like real code: any wrong keystream produces garbage
    that tests can catch.
    """
    if page_count <= 0:
        raise ValueError("page_count must be positive")
    out = bytearray()
    for page in range(page_count):
        block = hashlib.sha256(
            seed + b"|synth|" + page.to_bytes(4, "little")
        ).digest()
        out += block * (PAGE // len(block))
    return bytes(out)
