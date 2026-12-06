"""The live native layer: a real Windows realization of the lab.

Everything under this package runs the *real* operating-system mechanics
the model in ``veil/`` stands for: hardware access violations on
``PAGE_NOACCESS`` pages, a genuine vectored exception handler installed
through ``AddVectoredExceptionHandler``, cross-process reads via
``ReadProcessMemory``, and a page-granular protected region mapped from a
PE file emitted by this repository (``native/pe.py``).

No compiler and no committed binaries are involved: the host process is
this same Python interpreter, the protected image is generated at run
time, and all Windows access goes through :mod:`ctypes` — the standard
library.  The layer is Windows-only and 64-bit; importing it elsewhere
raises ``ImportError`` (tests and CI skip accordingly).

Layout:

* :mod:`native.winapi` — ctypes bindings, one explicit prototype each
* :mod:`native.veh`    — VEH registration with a safe callback wrapper
* :mod:`native.pe`     — PE32+ emitter / parser (portable, no winapi)
* :mod:`native.host`   — the protected process (``python -m native.host``)
* :mod:`native.analyst`— cross-process reader implementing the same
  contract as ``veil.process.ProtectedProcess``

What is real and what stands in for the real thing:
``docs/NATIVE_LIVE.md``.
"""
