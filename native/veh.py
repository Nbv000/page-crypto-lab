"""Installing a Python callback as a real vectored exception handler.

The delicacy is lifetime and re-entrancy, not the API call:

* the ``WINFUNCTYPE`` object must be referenced for as long as the
  handler is registered — if it is garbage-collected while ntdll still
  has the pointer, the next exception jumps into freed memory;
* the callback runs *on the faulting thread*, at an arbitrary point
  inside a foreign call; it must never raise, and it must answer fast;
* an access violation raised *by the handler itself* (say, a write to a
  page it forgot to make writable) would recurse forever — the guard
  flag turns that into an ordinary unhandled exception instead.

``VehGuard.on_access_violation(addr) -> bool`` receives the faulting
address (``ExceptionInformation[1]``) and answers whether the handler
owns the page.  Owned pages are expected to have been made readable by
the callback before it returns, so ``EXCEPTION_CONTINUE_EXECUTION``
resumes the faulting instruction against decrypted memory.
"""

from __future__ import annotations

import ctypes
from typing import Callable, Optional

from . import winapi

OnAccessViolation = Callable[[int, int], bool]
"""``(faulting_address, exception_code) -> handled``."""


class VehGuard:
    """A registered VEH whose dispatch logic lives in Python."""

    def __init__(self, on_access_violation: OnAccessViolation) -> None:
        self._on_av = on_access_violation
        self._in_handler = False
        # Keep the trampoline alive for the registration's lifetime.
        self._callback = winapi.PVECTORED_EXCEPTION_HANDLER(self._handler)
        self._handle: Optional[int] = None

    # -- lifecycle -------------------------------------------------------

    def install(self) -> None:
        if self._handle is not None:
            raise RuntimeError("VEH already installed")
        handle = winapi.kernel32.AddVectoredExceptionHandler(1, self._callback)
        if not handle:
            raise ctypes.WinError(winapi.last_error())
        self._handle = handle

    def remove(self) -> None:
        if self._handle is None:
            return
        winapi.kernel32.RemoveVectoredExceptionHandler(self._handle)
        self._handle = None

    def __enter__(self) -> "VehGuard":
        self.install()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.remove()

    # -- dispatch ----------------------------------------------------------

    def _handler(self, exc_ptr: int) -> int:
        """The C-level entry point; never raises, never recurses."""
        if self._in_handler:
            return winapi.EXCEPTION_CONTINUE_SEARCH
        self._in_handler = True
        try:
            pointers = ctypes.cast(
                exc_ptr, ctypes.POINTER(winapi.EXCEPTION_POINTERS)
            ).contents
            record = pointers.ExceptionRecord[0]
            if record.ExceptionCode != winapi.STATUS_ACCESS_VIOLATION:
                return winapi.EXCEPTION_CONTINUE_SEARCH
            faulting_address = record.ExceptionInformation[1]
            if self._on_av(faulting_address, record.ExceptionCode):
                return winapi.EXCEPTION_CONTINUE_EXECUTION
            return winapi.EXCEPTION_CONTINUE_SEARCH
        except Exception:
            # A raising handler would be escalated to a crash by ctypes;
            # fail visibly instead of swallowing: unhandled is louder.
            return winapi.EXCEPTION_CONTINUE_SEARCH
        finally:
            self._in_handler = False
