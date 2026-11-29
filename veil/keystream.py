"""Deterministic per-page keystreams ("gamma") for the toy protector.

A page-granular protector encrypts each page of a module with a stream
that the on-demand decryptor can regenerate.  Two families appear in the
wild, and they behave very differently when the module is rebuilt:

* **position-bound** (``build_bound=False``): the stream depends only on
  the page's offset inside the module.  A keystream recovered from one
  build also decrypts a rebuilt module — the *portable* family.
* **build-bound** (``build_bound=True``): the stream additionally depends
  on a per-build identifier.  Every rebuild rotates the whole keystream —
  the *build-local* family.

The generator is SHA-256 in counter mode with domain separation.  It
stands in for whatever the real scheme uses and keeps the lab
reproducible; importantly, the stream is a function of the page *offset*,
not of the module's load address.
"""

from __future__ import annotations

import hashlib

_LABEL = b"veil/pagegamma/v1"
_BLOCK = hashlib.sha256().digest_size  # 32


class GammaSource:
    """Deterministic per-page keystream generator."""

    def __init__(
        self,
        module_nonce: bytes,
        build_id: bytes = b"",
        *,
        build_bound: bool = False,
    ) -> None:
        if not module_nonce:
            raise ValueError("module_nonce must be non-empty")
        if build_bound and not build_id:
            raise ValueError("a build-bound source requires a non-empty build_id")
        self.module_nonce = module_nonce
        self.build_id = build_id
        self.build_bound = build_bound

    def gamma(self, page_index: int, length: int) -> bytes:
        """Return ``length`` keystream bytes for the page at ``page_index``.

        Stable across calls and independent of where the module is loaded:
        the stream keys on the page offset, mirroring offset-keyed (not
        address-keyed) schemes.
        """
        if page_index < 0:
            raise ValueError("page_index must be >= 0")
        if length < 0:
            raise ValueError("length must be >= 0")
        seed = self._seed(page_index)
        out = bytearray()
        counter = 0
        while len(out) < length:
            out += hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
            counter += 1
        return bytes(out[:length])

    def _seed(self, page_index: int) -> bytes:
        h = hashlib.new("sha256")
        h.update(_LABEL)
        h.update(b"|module|")
        h.update(self.module_nonce)
        if self.build_bound:
            h.update(b"|build|")
            h.update(self.build_id)
        h.update(b"|page|")
        h.update(page_index.to_bytes(8, "little"))
        return h.digest()

    def __repr__(self) -> str:  # pragma: no cover
        kind = "build-bound" if self.build_bound else "position-bound"
        return f"GammaSource({kind}, nonce={self.module_nonce!r})"
