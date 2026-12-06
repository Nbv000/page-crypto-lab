"""Pin the ctypes contracts of the winapi layer (Windows only).

The point of these tests is one historic bug class: a missing
``restype`` makes a 64-bit handle or address come back as a 32-bit int,
silently corrupting every pointer derived from it.  The prototypes are
part of the lab's story (``docs/NATIVE_LIVE.md``), so they get pinned
like behaviour.
"""

import ctypes
import sys
import unittest

try:
    from native import winapi
    HAVE_WINAPI = sys.platform == "win32"
except ImportError:
    HAVE_WINAPI = False


@unittest.skipUnless(HAVE_WINAPI, "native.winapi is Windows-only")
class TestWinapiContracts(unittest.TestCase):
    def test_pointer_sized(self):
        self.assertEqual(ctypes.sizeof(ctypes.c_void_p), 8)
        # code+flags (8) + nested record (8) + address (8)
        # + NumberParameters padded to 8 + 15 pointer-sized entries
        self.assertEqual(ctypes.sizeof(winapi.EXCEPTION_RECORD),
                         8 + 8 + 8 + 8 + 15 * 8)
        self.assertEqual(ctypes.sizeof(winapi.EXCEPTION_POINTERS), 16)

    def test_exception_information_is_pointer_sized(self):
        # ULONG_PTR, not ULONG: the faulting address must survive intact
        record = winapi.EXCEPTION_RECORD()
        record.ExceptionInformation[1] = 0x1234567890ABCDEF
        self.assertEqual(record.ExceptionInformation[1], 0x1234567890ABCDEF)

    def test_handle_returning_prototypes(self):
        from ctypes import c_void_p
        self.assertIs(winapi.kernel32.VirtualAlloc.restype, c_void_p)
        self.assertIs(winapi.kernel32.VirtualAlloc.restype, c_void_p)
        self.assertIs(winapi.kernel32.AddVectoredExceptionHandler.restype,
                      c_void_p)
        self.assertIs(winapi.kernel32.OpenProcess.restype, c_void_p)

    def test_size_t_prototypes(self):
        from ctypes import c_size_t
        self.assertIs(winapi.kernel32.VirtualQuery.restype, c_size_t)
        self.assertIs(winapi.kernel32.VirtualQueryEx.restype, c_size_t)
        self.assertIs(winapi.kernel32.ReadProcessMemory.argtypes[-1],
                      ctypes.POINTER(c_size_t))

    def test_real_allocation_roundtrip(self):
        buf = winapi.kernel32.VirtualAlloc(
            None, 0x1000, winapi.MEM_COMMIT | winapi.MEM_RESERVE,
            winapi.PAGE_READWRITE,
        )
        self.assertIsInstance(buf, int)
        self.assertGreater(buf, 0xFFFFFFFF)  # a real 64-bit address
        try:
            ctypes.memmove(buf, b"page-crypto-lab!", 16)
            self.assertEqual(ctypes.string_at(buf, 16), b"page-crypto-lab!")
        finally:
            winapi.kernel32.VirtualFree(winapi.c_void_p(buf), 0,
                                        winapi.MEM_RELEASE)


if __name__ == "__main__":
    unittest.main()