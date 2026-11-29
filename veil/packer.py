"""Page-wise encryption of a synthetic module image ("the shipped file").

The packer splits a raw module image into pages, encrypts code and state
pages with the keystream, and leaves plain data pages alone.  The
resulting :class:`PackedImage` is what "ships": the analyst side only
ever sees this object, exactly like a real on-disk protected binary.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Iterable, List, Optional, Set

from .keystream import GammaSource

PAGE = 0x1000
"""Page size used throughout the lab (x64 small page)."""


class PageKind(str, Enum):
    CODE = "code"    # encrypted, decryptable on demand
    DATA = "data"    # plain RW data, never encrypted
    STATE = "state"  # encrypted; plaintext exists only in the running phase


@dataclass
class Page:
    """One page of the packed image, at rest and in the clear."""

    index: int
    rva: int
    kind: PageKind
    plain: bytes
    cipher: bytes

    @property
    def encrypted(self) -> bool:
        return self.kind is not PageKind.DATA

    def plain_digest(self) -> str:
        return hashlib.sha256(self.plain).hexdigest()


@dataclass
class PackedImage:
    """A packed module: pages at rest plus a verifiable manifest."""

    pages: List[Page] = field(default_factory=list)
    module_nonce: bytes = b""

    # -- accessors ---------------------------------------------------

    def page_at(self, rva: int) -> Page:
        idx = rva // PAGE
        if idx >= len(self.pages):
            raise IndexError(f"rva 0x{rva:x} outside image")
        return self.pages[idx]

    def cipher_blob(self) -> bytes:
        return b"".join(p.cipher for p in self.pages)

    def file_digest(self) -> str:
        """Stable digest of the "shipped file" — the build identity."""
        h = hashlib.sha256()
        h.update(b"veil/packed/v1")
        h.update(self.module_nonce)
        for p in self.pages:
            h.update(p.kind.value.encode())
            h.update(p.cipher)
        return h.hexdigest()

    def manifest(self) -> str:
        """Human-verifiable manifest of every page's plaintext digest."""
        return json.dumps(
            {
                "format": 1,
                "page_size": PAGE,
                "page_count": len(self.pages),
                "file_digest": self.file_digest(),
                "pages": [
                    {
                        "page": p.index,
                        "rva": p.rva,
                        "kind": p.kind.value,
                        "plain_sha256": p.plain_digest(),
                    }
                    for p in self.pages
                ],
            },
            indent=2,
        )


def pack(
    raw: bytes,
    gamma: GammaSource,
    *,
    data_pages: Iterable[int] = (),
    state_pages: Iterable[int] = (),
    gamma_override: Optional[Dict[int, bytes]] = None,
) -> PackedImage:
    """Encrypt ``raw`` page by page.

    ``data_pages`` / ``state_pages`` select page roles (default: code).
    ``gamma_override`` lets a caller build a "partially rotated" keystream
    — some pages on the old stream, some on a new one — which is exactly
    the situation a cross-build analysis has to classify.
    """
    if len(raw) == 0 or len(raw) % PAGE != 0:
        raise ValueError(f"raw image must be a non-empty multiple of 0x{PAGE:x}")
    data_set: Set[int] = set(data_pages)
    state_set: Set[int] = set(state_pages)
    if data_set & state_set:
        raise ValueError("a page cannot be both DATA and STATE")
    override = gamma_override or {}
    pages: List[Page] = []
    for index in range(len(raw) // PAGE):
        rva = index * PAGE
        plain = raw[rva : rva + PAGE]
        if index in data_set:
            kind = PageKind.DATA
            cipher = plain
        else:
            kind = PageKind.STATE if index in state_set else PageKind.CODE
            stream = override.get(index)
            if stream is None:
                stream = gamma.gamma(index, PAGE)
            if len(stream) != PAGE:
                raise ValueError("gamma_override entry must be exactly one page")
            cipher = bytes(a ^ b for a, b in zip(plain, stream))
        pages.append(Page(index=index, rva=rva, kind=kind, plain=plain, cipher=cipher))
    return PackedImage(pages=pages, module_nonce=gamma.module_nonce)


def unpack(packed: PackedImage, gamma: GammaSource) -> bytes:
    """Recover the raw image (used by tests to prove round-trips)."""
    out = bytearray()
    for p in packed.pages:
        if not p.encrypted:
            out += p.cipher
            continue
        stream = gamma.gamma(p.index, PAGE)
        out += bytes(a ^ b for a, b in zip(p.cipher, stream))
    return bytes(out)
