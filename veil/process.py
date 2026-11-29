"""A simulated protected process: cold pages and an on-demand decryptor.

The control flow being modelled (see docs/NATIVE_LAYER.md for the mapping
to real platform primitives)::

    access to a cold page
        -> the access violation is raised (ColdPageFault)
        -> the in-process exception handler runs (decrypt + flip readable)
        -> the access restarts and succeeds — the caller never sees it

The keystream lives only here, inside the "protector runtime": the
analyst-side code (``bypass``) never needs it.  From outside, the only
lever for warming a page is to perform a *real* access and let the
process's own handler do the work — which is the point of the model.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Set, Tuple

from .keystream import GammaSource
from .packer import PAGE, PackedImage, PageKind


class ColdPageFault(Exception):
    """A read touched an encrypted (not-yet-decrypted) page."""

    def __init__(self, rva: int, page: int) -> None:
        super().__init__(f"cold page fault: rva 0x{rva:x} (page {page})")
        self.rva = rva
        self.page = page


class UnrecoverableFault(Exception):
    """The page faulted, but the decryptor does not own it."""


class ProtectedProcess:
    """In-memory model of a module running under the toy protector."""

    BOOT = "boot"
    RUN = "run"

    def __init__(
        self,
        packed: PackedImage,
        gamma: GammaSource,
        *,
        phase: str = BOOT,
        outside_decryptor: Sequence[int] = (),
        cool_after: Optional[int] = None,
    ) -> None:
        if phase not in (self.BOOT, self.RUN):
            raise ValueError(f"unknown phase {phase!r}")
        self.packed = packed
        self.gamma = gamma
        self.phase = phase
        self.cool_after = cool_after
        self._outside: Set[int] = set(outside_decryptor)
        self._warm: Set[int] = set()
        self._serial = 0
        self._last_touch: Dict[int, int] = {}
        self.fault_log: List[Tuple[int, int, str]] = []

    # -- introspection ------------------------------------------------

    @property
    def fault_count(self) -> int:
        return len(self.fault_log)

    @property
    def warm_pages(self) -> Set[int]:
        return set(self._warm)

    def page_state(self, rva: int) -> str:
        """Analyst-visible state of one page: cold / warm / data / zero."""
        page = self.packed.page_at(rva).index
        kind = self.packed.pages[page].kind
        if kind is PageKind.DATA:
            return "data"
        if kind is PageKind.STATE and self.phase == self.BOOT:
            return "zero-mapped"
        return "warm" if page in self._warm else "cold"

    def set_phase(self, phase: str) -> None:
        """Move between process phases (boot screen vs running world)."""
        if phase not in (self.BOOT, self.RUN):
            raise ValueError(f"unknown phase {phase!r}")
        if phase == self.phase:
            return
        self.phase = phase
        if phase == self.RUN:
            # state pages become real, encrypted pages of the running phase
            self._warm = {
                p
                for p in self._warm
                if self.packed.pages[p].kind is not PageKind.STATE
            }

    # -- memory access -------------------------------------------------

    def read(self, rva: int, length: int) -> bytes:
        """Read process memory the way an executing access would.

        A cold page raises the access fault into the in-process handler,
        which decrypts it, flips it readable, and lets the read restart:
        callers observe a plain read, the fault log observes the fault.
        """
        self._check_range(rva, length)
        first = rva // PAGE
        last = (rva + length - 1) // PAGE
        for page in range(first, last + 1):
            self._touch(page)
            if self._is_encrypted_cold(page):
                self._page_fault(page)
        self._maybe_cool()
        out = bytearray()
        for page in range(first, last + 1):
            out += self._memory(page)
        offset = rva - first * PAGE
        return bytes(out[offset : offset + length])

    # -- internals ------------------------------------------------------

    def _check_range(self, rva: int, length: int) -> None:
        if rva < 0 or length <= 0:
            raise ValueError("rva must be >= 0 and length > 0")
        end = rva + length
        if end > len(self.packed.pages) * PAGE:
            raise IndexError(f"read past image end (0x{end:x})")

    def _touch(self, page: int) -> None:
        self._serial += 1
        self._last_touch[page] = self._serial

    def _is_encrypted_cold(self, page: int) -> bool:
        record = self.packed.pages[page]
        if record.kind is PageKind.DATA:
            return False
        if record.kind is PageKind.STATE and self.phase == self.BOOT:
            return False  # mapped readable-zero: no fault, nothing to decrypt
        return page not in self._warm

    def _page_fault(self, page: int) -> None:
        """The access violation is delivered to the in-process handler."""
        self._handler(ColdPageFault(page * PAGE, page))

    def _handler(self, fault: ColdPageFault) -> None:
        """The protector's exception handler: decrypt, make readable."""
        self.fault_log.append((self._serial, fault.page, self.phase))
        if fault.page in self._outside:
            raise UnrecoverableFault(
                f"page {fault.page} is outside the decryptor's domain"
            )
        self._warm.add(fault.page)

    def _memory(self, page: int) -> bytes:
        record = self.packed.pages[page]
        if record.kind is PageKind.DATA:
            return record.cipher  # stored plain
        if record.kind is PageKind.STATE and self.phase == self.BOOT:
            return bytes(len(record.plain))
        if page not in self._warm:
            raise AssertionError("unreadable page after decrypt pass (bug)")
        return record.plain

    def _maybe_cool(self) -> None:
        """Idle warm pages re-encrypt (protection churn)."""
        if self.cool_after is None:
            return
        for page in list(self._warm):
            if self._serial - self._last_touch.get(page, 0) > self.cool_after:
                self._warm.discard(page)
