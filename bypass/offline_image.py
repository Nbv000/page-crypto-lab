"""Offline reconstruction: decrypt the shipped file with a recovered table.

The result is a static image plus a *ledger*: recovered and plain-data
ranges are readable, everything else raises ``NoAccessException``.  This
is the offline analogue of NOACCESS pages in the live process — the
mirror of what the protection does, with the tool on the other side.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from veil.packer import PAGE, PackedImage, PageKind
from veil.process import ProtectedProcess, UnrecoverableFault

from .recover import GammaTable


class NoAccessException(Exception):
    """Read hit a page the offline ledger marks as not-recovered."""


@dataclass
class Run:
    start_rva: int
    length: int
    verified: bool
    kind: str  # "data" or "recovered"


@dataclass
class ImageStats:
    total_pages: int
    encrypted_pages: int
    recovered_verified: int
    recovered_assumed: int
    noaccess: int

    @property
    def encrypted_coverage(self) -> float:
        if self.encrypted_pages == 0:
            return 0.0
        return (self.recovered_verified + self.recovered_assumed) / self.encrypted_pages


class OfflineImage:
    """Static rebuild of the module from the shipped file + a gamma table."""

    def __init__(self, packed: PackedImage, table: GammaTable) -> None:
        self._packed = packed
        self._pages: List[Optional[bytes]] = []
        self._flags: List[Optional[str]] = []  # verified / assumed / data / None
        for record in packed.pages:
            if record.kind is PageKind.DATA:
                self._pages.append(record.cipher)
                self._flags.append("data")
                continue
            gamma = table.gamma_for(record.index)
            entry = table.entry(record.index)
            if gamma is None:
                self._pages.append(None)
                self._flags.append(None)
                continue
            self._pages.append(bytes(a ^ b for a, b in zip(record.cipher, gamma)))
            self._flags.append("verified" if entry and entry.verified else "assumed")

    # -- accessors -----------------------------------------------------

    def page_flag(self, page: int) -> Optional[str]:
        """verified / assumed / data / None (not recovered)."""
        return self._flags[page]

    def read(self, rva: int, length: int) -> bytes:
        """Read the offline image, honouring the ledger."""
        if rva < 0 or length <= 0:
            raise ValueError("rva must be >= 0 and length > 0")
        first = rva // PAGE
        last = (rva + length - 1) // PAGE
        for page in range(first, last + 1):
            if self._pages[page] is None:
                raise NoAccessException(
                    f"page {page} (rva 0x{page * PAGE:x}) not recovered"
                )
        out = b"".join(self._pages[page] for page in range(first, last + 1))
        offset = rva - first * PAGE
        return out[offset : offset + length]

    def ledger(self) -> List[Run]:
        """Merge contiguous readable pages into runs."""
        runs: List[Run] = []
        for page, flag in enumerate(self._flags):
            if flag is None:
                continue
            rva = page * PAGE
            kind = "data" if flag == "data" else "recovered"
            verified = flag in ("data", "verified")
            if (
                runs
                and runs[-1].start_rva + runs[-1].length == rva
                and runs[-1].kind == kind
                and runs[-1].verified == verified
            ):
                runs[-1].length += PAGE
            else:
                runs.append(Run(rva, PAGE, verified, kind))
        return runs

    def stats(self) -> ImageStats:
        return ImageStats(
            total_pages=len(self._pages),
            encrypted_pages=sum(1 for f in self._flags if f != "data"),
            recovered_verified=sum(1 for f in self._flags if f == "verified"),
            recovered_assumed=sum(1 for f in self._flags if f == "assumed"),
            noaccess=sum(1 for f in self._flags if f is None),
        )

    def matches_process(self, process: ProtectedProcess) -> Tuple[int, int]:
        """Byte-compare every recovered encrypted page with the live process.

        Callers are responsible for putting the process in the right phase
        first: a state page read at boot is zeros, not its running image.
        """
        matched = mismatched = 0
        for page, data in enumerate(self._pages):
            if data is None or self._flags[page] == "data":
                continue
            try:
                live = process.read(page * PAGE, PAGE)
            except UnrecoverableFault:
                continue
            if live == data:
                matched += 1
            else:
                mismatched += 1
        return matched, mismatched
