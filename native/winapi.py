"""Explicit ctypes bindings for the native layer (Windows only).

Every prototype is pinned here on purpose.  The classic ctypes trap this
module exists to avoid: a function returning a handle or address
defaults to ``c_int`` (32-bit), silently truncating 64-bit pointers —
a real bug class this project's history paid for once already.  The
contracts are pinned by ``tests/test_winapi_contract.py``.

All calls go through ``WinDLL(..., use_last_error=True)`` so failures
surface via :func:`ctypes.get_last_error` without racing other threads.
"""

from __future__ import annotations

import ctypes
import sys

if sys.platform != "win32":  # pragma: no cover - exercised on CI linux
    raise ImportError("native.winapi is Windows-only")

from ctypes import (POINTER, WINFUNCTYPE, Structure, c_char_p, c_int,
                    c_long, c_size_t, c_ubyte, c_ulong, c_void_p)

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
msvcrt = ctypes.CDLL("msvcrt")

# --- memory -----------------------------------------------------------------

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20

MEM_COMMITTED = 0x1000

# --- process access -----------------------------------------------------------

PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

ERROR_INVALID_HANDLE = 6
ERROR_PARTIAL_COPY = 299

# --- exceptions ----------------------------------------------------------------

EXCEPTION_CONTINUE_SEARCH = 0
EXCEPTION_CONTINUE_EXECUTION = -1  # returned through a c_long

STATUS_ACCESS_VIOLATION = 0xC0000005


class MEMORY_BASIC_INFORMATION(Structure):
    """VirtualQuery result (x64 layout: 48 bytes)."""

    _fields_ = [
        ("BaseAddress", c_void_p),
        ("AllocationBase", c_void_p),
        ("AllocationProtect", c_ulong),
        ("_pad1", c_ulong),
        ("RegionSize", c_size_t),
        ("State", c_ulong),
        ("Protect", c_ulong),
        ("Type", c_ulong),
        ("_pad2", c_ulong),
    ]


class EXCEPTION_RECORD(Structure):
    """The record ntdll hands to exception handlers (x64)."""

    _fields_ = [
        ("ExceptionCode", c_ulong),
        ("ExceptionFlags", c_ulong),
        ("ExceptionRecord", c_void_p),   # PEXCEPTION_RECORD (nested)
        ("ExceptionAddress", c_void_p),
        ("NumberParameters", c_ulong),
        # ULONG_PTR array: pointer-sized.  Declaring this as c_ulong
        # truncates the fault address to 32 bits — the exact bug the
        # winapi contract test exists to prevent.
        ("ExceptionInformation", c_size_t * 15),
    ]


class EXCEPTION_POINTERS(Structure):
    _fields_ = [
        ("ExceptionRecord", POINTER(EXCEPTION_RECORD)),
        ("ContextRecord", c_void_p),
    ]


PVECTORED_EXCEPTION_HANDLER = WINFUNCTYPE(c_long, c_void_p)

# --- prototypes ----------------------------------------------------------------

kernel32.VirtualAlloc.restype = c_void_p
kernel32.VirtualAlloc.argtypes = [c_void_p, c_size_t, c_ulong, c_ulong]

kernel32.VirtualFree.restype = c_int
kernel32.VirtualFree.argtypes = [c_void_p, c_size_t, c_ulong]

kernel32.VirtualProtect.restype = c_int
kernel32.VirtualProtect.argtypes = [c_void_p, c_size_t, c_ulong,
                                     POINTER(c_ulong)]

kernel32.VirtualQuery.restype = c_size_t
kernel32.VirtualQuery.argtypes = [c_void_p, POINTER(MEMORY_BASIC_INFORMATION),
                                  c_size_t]

kernel32.VirtualQueryEx.restype = c_size_t
kernel32.VirtualQueryEx.argtypes = [c_void_p, c_void_p,
                                    POINTER(MEMORY_BASIC_INFORMATION),
                                    c_size_t]

kernel32.AddVectoredExceptionHandler.restype = c_void_p
kernel32.AddVectoredExceptionHandler.argtypes = [c_ulong, PVECTORED_EXCEPTION_HANDLER]

kernel32.RemoveVectoredExceptionHandler.restype = c_ulong
kernel32.RemoveVectoredExceptionHandler.argtypes = [c_void_p]

kernel32.OpenProcess.restype = c_void_p
kernel32.OpenProcess.argtypes = [c_ulong, c_int, c_ulong]

kernel32.ReadProcessMemory.restype = c_int
kernel32.ReadProcessMemory.argtypes = [c_void_p, c_void_p, c_void_p,
                                       c_size_t, POINTER(c_size_t)]

kernel32.CloseHandle.restype = c_int
kernel32.CloseHandle.argtypes = [c_void_p]

kernel32.TerminateProcess.restype = c_int
kernel32.TerminateProcess.argtypes = [c_void_p, c_ulong]

kernel32.GetCurrentProcessId.restype = c_ulong
kernel32.GetCurrentProcessId.argtypes = []

# msvcrt.memcpy is the "real load" primitive: a plain user-mode memcpy
# through a foreign function call, so the GIL is released while it runs
# and a fault inside it dispatches to our VEH cleanly (see
# docs/NATIVE_LIVE.md).
msvcrt.memcpy.restype = c_void_p
msvcrt.memcpy.argtypes = [c_void_p, c_void_p, c_size_t]


def last_error() -> int:
    """The GetLastError value of the most recent call in this thread."""
    return ctypes.get_last_error()


def memcpy_into(dst: c_char_p, src: int, length: int) -> None:
    """A real user-mode load of ``length`` bytes from ``src`` (GIL free)."""
    msvcrt.memcpy(dst, c_void_p(src), length)


__all__ = [
    "kernel32", "msvcrt",
    "MEM_COMMIT", "MEM_RESERVE", "MEM_RELEASE", "MEM_COMMITTED",
    "PAGE_NOACCESS", "PAGE_READONLY", "PAGE_READWRITE", "PAGE_EXECUTE_READ",
    "PROCESS_TERMINATE", "PROCESS_QUERY_INFORMATION", "PROCESS_VM_READ",
    "ERROR_INVALID_HANDLE", "ERROR_PARTIAL_COPY",
    "EXCEPTION_CONTINUE_SEARCH", "EXCEPTION_CONTINUE_EXECUTION",
    "STATUS_ACCESS_VIOLATION",
    "MEMORY_BASIC_INFORMATION", "EXCEPTION_RECORD", "EXCEPTION_POINTERS",
    "PVECTORED_EXCEPTION_HANDLER",
    "last_error", "memcpy_into",
    "c_char_p", "c_int", "c_size_t", "c_ulong", "c_void_p", "POINTER",
    "Structure", "c_long", "c_ubyte",
]
